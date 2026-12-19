package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"go-mcp-file/internal/policy"
)

type Permissions struct {
	Read   *bool `json:"read,omitempty"`
	List   *bool `json:"list,omitempty"`
	Write  *bool `json:"write,omitempty"`
	Delete *bool `json:"delete,omitempty"`
}

type Root struct {
	ID                   string      `json:"id"`
	Path                 string      `json:"path"`
	Access               Permissions `json:"access,omitempty"`
	IncludeFiles         []string    `json:"include_files,omitempty"`
	ExcludeFiles         []string    `json:"exclude_files,omitempty"`
	AllowSensitiveFiles  *bool       `json:"allow_sensitive_files,omitempty"`
	AllowSensitiveFilesB bool        `json:"-"`
}

type Config struct {
	BaseDir                string      `json:"base_dir,omitempty"`
	Roots                  []Root      `json:"roots,omitempty"`
	DefaultRoot            string      `json:"default_root,omitempty"`
	Listen                 string      `json:"listen"`
	AuthTokenEnv           string      `json:"auth_token_env"`
	MaxFileBytes           int64       `json:"max_file_bytes"`
	MaxListEntries         int         `json:"max_list_entries"`
	MaxListDepth           int         `json:"max_list_depth"`
	MaxListWork            int         `json:"max_list_work"`
	ReadOnly               bool        `json:"read_only"`
	Permissions            Permissions `json:"permissions"`
	AllowedOrigins          []string    `json:"allowed_origins"`
	IncludeFiles            []string    `json:"include_files"`
	ExcludeFiles            []string    `json:"exclude_files"`
	AllowSensitiveFiles     bool        `json:"allow_sensitive_files"`
	AuditFile               string      `json:"audit_file"`
	MaxRequestBodyBytes     int64       `json:"max_request_body_bytes"`
	ReadTimeoutSeconds      int         `json:"read_timeout_seconds"`
	ReadHeaderTimeoutSeconds int        `json:"read_header_timeout_seconds"`
	WriteTimeoutSeconds     int         `json:"write_timeout_seconds"`
	IdleTimeoutSeconds      int         `json:"idle_timeout_seconds"`
	MaxConnections          int         `json:"max_connections"`
	MaxSessions             int         `json:"max_sessions"`
	SessionTimeoutSeconds   int         `json:"session_timeout_seconds"`
	RequestsPerMinute       int         `json:"requests_per_minute"`
	RateLimitBurst          int         `json:"rate_limit_burst"`
	TrustedProxyCIDRs       []string    `json:"trusted_proxy_cidrs"`
	MaxConcurrentDiskOps     int         `json:"max_concurrent_disk_ops"`
	MinFreeBytes             int64       `json:"min_free_bytes"`
	MaxStoredBytes           int64       `json:"max_stored_bytes"`
	Metrics                  MetricsConfig `json:"metrics"`
}

type MetricsConfig struct {
	Enabled bool   `json:"enabled"`
	Listen  string `json:"listen"`
}

type EffectiveRoot struct {
	ID                  string
	Path                string
	Access              [4]bool
	IncludeFiles        []string
	ExcludeFiles        []string
	AllowSensitiveFiles bool
}

var rootIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

func (p Permissions) allAbsent() bool {
	return p.Read == nil && p.List == nil && p.Write == nil && p.Delete == nil
}

func boolValue(value *bool, fallback bool) bool {
	if value == nil {
		return fallback
	}
	return *value
}

func (c *Config) NormalizeAndValidate() error {
	// Keep historically permissive global permissions, but treat any
	// per-root access object as restrictive: unspecified permissions are false.
	if c.Permissions.allAbsent() {
		c.Permissions = Permissions{Read: ptr(true), List: ptr(true), Write: ptr(true), Delete: ptr(true)}
	}
	if c.ReadOnly && (boolValue(c.Permissions.Write, false) || boolValue(c.Permissions.Delete, false)) {
		return errors.New("read_only cannot be combined with permissions.write or permissions.delete")
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	if c.MaxFileBytes <= 0 {
		c.MaxFileBytes = 10 << 20
	}
	if c.MaxListEntries <= 0 {
		c.MaxListEntries = 1000
	}
	if c.MaxListDepth <= 0 {
		c.MaxListDepth = 32
	}
	if c.MaxListWork <= 0 {
		c.MaxListWork = 100000
	}
	if c.MaxRequestBodyBytes < 0 {
		return errors.New("max_request_body_bytes cannot be negative")
	}
	if c.MaxRequestBodyBytes == 0 {
		c.MaxRequestBodyBytes = 1 << 20
	}
	if c.ReadTimeoutSeconds < 0 || c.ReadHeaderTimeoutSeconds < 0 || c.WriteTimeoutSeconds < 0 || c.IdleTimeoutSeconds < 0 {
		return errors.New("HTTP timeouts cannot be negative")
	}
	if c.ReadTimeoutSeconds == 0 {
		c.ReadTimeoutSeconds = 15
	}
	if c.ReadHeaderTimeoutSeconds == 0 {
		c.ReadHeaderTimeoutSeconds = 10
	}
	if c.IdleTimeoutSeconds == 0 {
		c.IdleTimeoutSeconds = 60
	}
	if c.MaxConnections < 0 || c.MaxSessions < 0 || c.SessionTimeoutSeconds < 0 {
		return errors.New("connection, session, and session-timeout limits cannot be negative")
	}
	if c.MaxConnections == 0 {
		c.MaxConnections = 128
	}
	if c.MaxSessions == 0 {
		c.MaxSessions = 64
	}
	if c.SessionTimeoutSeconds == 0 {
		c.SessionTimeoutSeconds = 1800
	}
	if c.RequestsPerMinute < 0 || c.RateLimitBurst < 0 {
		return errors.New("rate limits cannot be negative")
	}
	if c.RequestsPerMinute == 0 {
		c.RequestsPerMinute = 60
	}
	if c.RateLimitBurst == 0 {
		c.RateLimitBurst = 10
	}
	if c.MaxConcurrentDiskOps < 0 || c.MinFreeBytes < 0 || c.MaxStoredBytes < 0 {
		return errors.New("disk operation, free-space, and storage limits cannot be negative")
	}
	if c.MaxConcurrentDiskOps == 0 {
		c.MaxConcurrentDiskOps = 8
	}
	if c.TrustedProxyCIDRs == nil {
		c.TrustedProxyCIDRs = []string{}
	}
	for _, cidr := range c.TrustedProxyCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("invalid trusted proxy CIDR %q", cidr)
		}
	}
	if c.Metrics.Enabled {
		addr, err := net.ResolveTCPAddr("tcp", c.Metrics.Listen)
		if err != nil || !addr.IP.IsLoopback() {
			return errors.New("metrics.listen must resolve to a loopback address")
		}
	}
	if c.BaseDir != "" && len(c.Roots) != 0 {
		return errors.New("base_dir and roots cannot both be configured")
	}
	if len(c.Roots) == 0 {
		if c.BaseDir == "" {
			return errors.New("one of base_dir or roots is required")
		}
		c.Roots = []Root{{ID: "default", Path: c.BaseDir}}
		c.DefaultRoot = "default"
	}
	seen := make(map[string]struct{}, len(c.Roots))
	for index := range c.Roots {
		root := &c.Roots[index]
		if !rootIDPattern.MatchString(root.ID) || strings.Contains(root.ID, "..") {
			return fmt.Errorf("invalid root ID %q", root.ID)
		}
		key := strings.ToLower(root.ID)
		if _, ok := seen[key]; ok {
			return fmt.Errorf("duplicate root ID %q", root.ID)
		}
		seen[key] = struct{}{}
		if root.ID == "@" || strings.HasPrefix(root.ID, "@") {
			return fmt.Errorf("reserved root ID %q", root.ID)
		}
		if root.Path == "" || !filepath.IsAbs(root.Path) {
			return fmt.Errorf("root %q path must be absolute", root.ID)
		}
		resolved, err := filepath.EvalSymlinks(root.Path)
		if err != nil {
			return fmt.Errorf("root %q path is invalid: %w", root.ID, err)
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("root %q path must be an existing directory", root.ID)
		}
		root.Path = resolved
		if root.AllowSensitiveFiles != nil {
			root.AllowSensitiveFilesB = *root.AllowSensitiveFiles
		}
		for _, pattern := range append(append([]string{}, root.IncludeFiles...), root.ExcludeFiles...) {
			if err := policy.ValidatePattern(pattern); err != nil {
				return fmt.Errorf("root %q has invalid policy pattern %q: %w", root.ID, pattern, err)
			}
		}
	}
	if c.DefaultRoot == "" {
		c.DefaultRoot = c.Roots[0].ID
	}
	if _, ok := seen[strings.ToLower(c.DefaultRoot)]; !ok {
		return fmt.Errorf("default_root %q is not configured", c.DefaultRoot)
	}
	if c.AllowedOrigins == nil {
		c.AllowedOrigins = []string{}
	}
	if c.IncludeFiles == nil {
		c.IncludeFiles = []string{}
	}
	if c.ExcludeFiles == nil {
		c.ExcludeFiles = []string{}
	}
	return nil
}

func (c *Config) EffectiveRoots() []EffectiveRoot {
	global := [4]bool{boolValue(c.Permissions.Read, false), boolValue(c.Permissions.List, false), boolValue(c.Permissions.Write, false), boolValue(c.Permissions.Delete, false)}
	roots := make([]EffectiveRoot, len(c.Roots))
	for i, root := range c.Roots {
		access := global
		if !root.Access.allAbsent() {
			access = [4]bool{global[0] && boolValue(root.Access.Read, false), global[1] && boolValue(root.Access.List, false), global[2] && boolValue(root.Access.Write, false), global[3] && boolValue(root.Access.Delete, false)}
		}
		include := c.IncludeFiles
		exclude := c.ExcludeFiles
		if root.IncludeFiles != nil {
			include = root.IncludeFiles
		}
		if root.ExcludeFiles != nil {
			exclude = root.ExcludeFiles
		}
		allowSensitive := c.AllowSensitiveFiles || root.AllowSensitiveFilesB
		roots[i] = EffectiveRoot{ID: root.ID, Path: root.Path, Access: access, IncludeFiles: append([]string(nil), include...), ExcludeFiles: append([]string(nil), exclude...), AllowSensitiveFiles: allowSensitive}
	}
	return roots
}

func ptr(v bool) *bool { return &v }

func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Config{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Config{}, errors.New("config must contain exactly one JSON value")
	}
	if err := c.NormalizeAndValidate(); err != nil {
		return Config{}, err
	}
	return c, nil
}
