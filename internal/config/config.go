package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/vignemail1/go-mcp-file/internal/files"
)

type Permissions struct {
	Read   bool `json:"read"`
	List   bool `json:"list"`
	Write  bool `json:"write"`
	Delete bool `json:"delete"`
}

type Metrics struct {
	Enabled bool   `json:"enabled"`
	Listen  string `json:"listen,omitempty"`
}

type Root struct {
	ID                  string       `json:"id"`
	Path                string       `json:"path"`
	Access              *Permissions `json:"access,omitempty"`
	IncludeFiles        []string     `json:"include_files,omitempty"`
	ExcludeFiles        []string     `json:"exclude_files,omitempty"`
	AllowSensitiveFiles bool         `json:"allow_sensitive_files,omitempty"`
}

type Config struct {
	Roots                    []Root       `json:"roots,omitempty"`
	DefaultRoot              string       `json:"default_root,omitempty"`
	Metrics                  Metrics      `json:"metrics,omitempty"`
	BaseDir                  string       `json:"base_dir"`
	Listen                   string       `json:"listen"`
	AuthTokenEnv             string       `json:"auth_token_env"`
	MaxFileBytes             int64        `json:"max_file_bytes"`
	MaxListEntries           int          `json:"max_list_entries"`
	AllowedOrigins           []string     `json:"allowed_origins"`
	Permissions              *Permissions `json:"permissions,omitempty"`
	ReadOnly                 bool         `json:"read_only,omitempty"`
	Token                    string       `json:"-"`
	MaxRequestBodyBytes      int64        `json:"max_request_body_bytes"`
	ReadTimeoutSeconds       int          `json:"read_timeout_seconds"`
	ReadHeaderTimeoutSeconds int          `json:"read_header_timeout_seconds"`
	WriteTimeoutSeconds      int          `json:"write_timeout_seconds"`
	IdleTimeoutSeconds       int          `json:"idle_timeout_seconds"`
	MaxConnections           int          `json:"max_connections"`
	MaxSessions              int          `json:"max_sessions"`
	SessionTimeoutSeconds    int          `json:"session_timeout_seconds"`
	RequestsPerMinute        int          `json:"requests_per_minute"`
	RateLimitBurst           int          `json:"rate_limit_burst"`
	TrustedProxyCIDRs        []string     `json:"trusted_proxy_cidrs"`
	MaxConcurrentDiskOps     int          `json:"max_concurrent_disk_ops"`
	MaxListDepth             int          `json:"max_list_depth"`
	MaxListWork              int          `json:"max_list_work"`
	MinFreeBytes             int64        `json:"min_free_bytes"`
	MaxStoredBytes           int64        `json:"max_stored_bytes"`
	AuditFile                string       `json:"audit_file,omitempty"`
	IncludeFiles             []string     `json:"include_files,omitempty"`
	ExcludeFiles             []string     `json:"exclude_files,omitempty"`
	AllowSensitiveFiles      bool         `json:"allow_sensitive_files,omitempty"`
}

func Load(name string) (Config, error) {
	return load(name, false)
}

// LoadForStdio loads configuration for stdio transport, where HTTP settings do not apply.
func LoadForStdio(name string) (Config, error) {
	return load(name, true)
}

func load(name string, stdio bool) (Config, error) {
	f, err := os.Open(name)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()
	var c Config
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return Config{}, err
	}
	var trailing any
	if err := d.Decode(&trailing); err != io.EOF {
		return Config{}, errors.New("configuration must contain one JSON object")
	}
	if c.Permissions == nil {
		c.Permissions = &Permissions{Read: true, List: true, Write: true, Delete: true}
	}
	if c.ReadOnly {
		if c.Permissions.Write || c.Permissions.Delete {
			return Config{}, errors.New("read_only cannot be combined with enabled write or delete permissions")
		}
	}
	if len(c.Roots) == 0 {
		if c.BaseDir == "" {
			return Config{}, errors.New("base_dir is required when roots is omitted")
		}
		if err := files.ValidatePolicy(files.Policy{Include: c.IncludeFiles, Exclude: c.ExcludeFiles, AllowSensitiveFiles: c.AllowSensitiveFiles}); err != nil {
			return Config{}, err
		}
		c.Roots = []Root{{ID: "default", Path: c.BaseDir, IncludeFiles: c.IncludeFiles, ExcludeFiles: c.ExcludeFiles, AllowSensitiveFiles: c.AllowSensitiveFiles}}
	} else {
		if c.BaseDir != "" {
			return Config{}, errors.New("base_dir and roots cannot both be configured")
		}
		if len(c.IncludeFiles) > 0 || len(c.ExcludeFiles) > 0 || c.AllowSensitiveFiles {
			return Config{}, errors.New("legacy file policies cannot be combined with roots; set policy on each root")
		}
	}
	seen := make(map[string]bool, len(c.Roots))
	seenPaths := make(map[string]bool, len(c.Roots))
	for i := range c.Roots {
		r := &c.Roots[i]
		if !validRootID(r.ID) || seen[strings.ToLower(r.ID)] {
			return Config{}, fmt.Errorf("root ID %q is invalid or ambiguous", r.ID)
		}
		seen[strings.ToLower(r.ID)] = true
		if !filepath.IsAbs(r.Path) {
			return Config{}, fmt.Errorf("root %q path must be absolute", r.ID)
		}
		r.Path, err = filepath.EvalSymlinks(r.Path)
		if err != nil {
			return Config{}, fmt.Errorf("resolve root %q: %w", r.ID, err)
		}
		r.Path = filepath.Clean(r.Path)
		pathKey := r.Path
		if runtime.GOOS == "windows" {
			pathKey = strings.ToLower(pathKey)
		}
		if seenPaths[pathKey] {
			return Config{}, fmt.Errorf("root %q duplicates another configured path", r.ID)
		}
		seenPaths[pathKey] = true
		st, e := os.Stat(r.Path)
		if e != nil || !st.IsDir() {
			return Config{}, fmt.Errorf("root %q path must be an existing directory", r.ID)
		}
		if r.Path == filepath.VolumeName(r.Path)+string(os.PathSeparator) || r.Path == string(os.PathSeparator) {
			return Config{}, fmt.Errorf("root %q cannot be a filesystem root", r.ID)
		}
		if e := files.ValidatePolicy(files.Policy{Include: r.IncludeFiles, Exclude: r.ExcludeFiles, AllowSensitiveFiles: r.AllowSensitiveFiles}); e != nil {
			return Config{}, fmt.Errorf("root %q policy: %w", r.ID, e)
		}
	}
	if c.DefaultRoot == "" {
		c.DefaultRoot = c.Roots[0].ID
	}
	defaultFound := false
	for _, root := range c.Roots {
		if root.ID == c.DefaultRoot {
			defaultFound = true
			break
		}
	}
	if !defaultFound {
		return Config{}, errors.New("default_root must exactly identify a configured root")
	}
	c.BaseDir = c.Roots[0].Path // compatibility for existing single-root sandbox/logging callers
	if !stdio && c.Metrics.Enabled {
		if c.Metrics.Listen == "" {
			c.Metrics.Listen = "127.0.0.1:9090"
		}
		mh, _, e := validateListenAddress(c.Metrics.Listen)
		if e != nil {
			return Config{}, fmt.Errorf("invalid metrics listen address: %w", e)
		}
		if !isLoopback(mh) {
			return Config{}, errors.New("metrics listener must use an explicit loopback IP; external exposure is unsafe")
		}
	}
	if stdio {
		c.Metrics.Enabled = false
		c.Listen = ""
	} else {
		if c.Listen == "" {
			c.Listen = "127.0.0.1:8080"
		}
		host, _, err := validateListenAddress(c.Listen)
		if err != nil {
			return Config{}, fmt.Errorf("invalid listen address: %w", err)
		}
		if c.AuthTokenEnv != "" {
			c.Token = os.Getenv(c.AuthTokenEnv)
		}
		if c.Token == "" && !isLoopback(host) {
			return Config{}, errors.New("a non-empty auth token is required on non-loopback listeners")
		}
	}
	if c.MaxFileBytes == 0 {
		c.MaxFileBytes = 10 << 20
	}
	if c.MaxFileBytes < 1 || c.MaxFileBytes > 1<<30 {
		return Config{}, errors.New("max_file_bytes must be between 1 and 1 GiB")
	}
	if c.MaxListEntries == 0 {
		c.MaxListEntries = 1000
	}
	if c.MaxListEntries < 1 || c.MaxListEntries > 100000 {
		return Config{}, errors.New("max_list_entries must be between 1 and 100000")
	}
	if !stdio {
		for _, origin := range c.AllowedOrigins {
			if origin != "*" && !strings.HasPrefix(origin, "http://") && !strings.HasPrefix(origin, "https://") {
				return Config{}, errors.New("allowed origins must be HTTP(S) origins")
			}
		}
	}
	defaults := map[*int]int{&c.MaxConcurrentDiskOps: 8, &c.MaxListDepth: 16, &c.MaxListWork: 10000}
	if !stdio {
		defaults[&c.ReadTimeoutSeconds] = 30
		defaults[&c.ReadHeaderTimeoutSeconds] = 10
		defaults[&c.WriteTimeoutSeconds] = 60
		defaults[&c.IdleTimeoutSeconds] = 120
		defaults[&c.MaxConnections] = 128
		defaults[&c.MaxSessions] = 128
		defaults[&c.SessionTimeoutSeconds] = 900
		defaults[&c.RequestsPerMinute] = 120
		defaults[&c.RateLimitBurst] = 30
	}
	for ptr, value := range defaults {
		if *ptr == 0 {
			*ptr = value
		}
		if *ptr < 1 {
			return Config{}, errors.New("resource control settings must be positive")
		}
	}
	if !stdio {
		if c.MaxRequestBodyBytes == 0 {
			c.MaxRequestBodyBytes = 4 << 20
		}
		if c.MaxRequestBodyBytes < 1024 || c.MaxRequestBodyBytes > 64<<20 {
			return Config{}, errors.New("max_request_body_bytes must be 1 KiB..64 MiB")
		}
	}
	if c.MinFreeBytes < 0 || c.MaxStoredBytes < 0 {
		return Config{}, errors.New("storage quotas cannot be negative")
	}
	if !stdio {
		for _, cidr := range c.TrustedProxyCIDRs {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				return Config{}, fmt.Errorf("invalid trusted proxy CIDR: %w", err)
			}
		}
	}
	return c, nil
}

// validateListenAddress accepts only a syntactically valid host:port pair. A
// host may be a DNS name for an authenticated non-loopback listener, but
// loopback authorization is granted only to an explicit IP literal.
func validateListenAddress(address string) (string, string, error) {
	if strings.ContainsAny(address, "\\/\x00\r\n\t ") {
		return "", "", errors.New("listener address contains forbidden characters")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", "", err
	}
	if host == "" || port == "" {
		return "", "", errors.New("listener host and port are required")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 0 || p > 65535 {
		return "", "", errors.New("listener port must be numeric and between 0 and 65535")
	}
	return host, port, nil
}

func isLoopback(host string) bool {
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func validRootID(id string) bool {
	if id == "" || id == "." || id == ".." || strings.EqualFold(id, "@") || strings.EqualFold(id, "mcp-file") || strings.HasPrefix(id, ".") {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func (c Config) RootPaths() []string {
	out := make([]string, len(c.Roots))
	for i, r := range c.Roots {
		out[i] = r.Path
	}
	return out
}
