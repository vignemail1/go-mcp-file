package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

type Permissions struct {
	Read   bool `json:"read"`
	List   bool `json:"list"`
	Write  bool `json:"write"`
	Delete bool `json:"delete"`
}

type Config struct {
	BaseDir        string       `json:"base_dir"`
	Listen         string       `json:"listen"`
	AuthTokenEnv   string       `json:"auth_token_env"`
	MaxFileBytes   int64        `json:"max_file_bytes"`
	MaxListEntries int          `json:"max_list_entries"`
	AllowedOrigins []string     `json:"allowed_origins"`
	Permissions    *Permissions `json:"permissions,omitempty"`
	ReadOnly       bool         `json:"read_only,omitempty"`
	Token          string       `json:"-"`
}

func Load(name string) (Config, error) {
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
	if d.More() {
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
	if c.BaseDir == "" {
		return Config{}, errors.New("base_dir is required")
	}
	if !filepath.IsAbs(c.BaseDir) {
		return Config{}, errors.New("base_dir must be absolute")
	}
	c.BaseDir, err = filepath.EvalSymlinks(c.BaseDir)
	if err != nil {
		return Config{}, fmt.Errorf("resolve base_dir: %w", err)
	}
	c.BaseDir = filepath.Clean(c.BaseDir)
	st, err := os.Stat(c.BaseDir)
	if err != nil || !st.IsDir() {
		return Config{}, errors.New("base_dir must be an existing directory")
	}
	if c.BaseDir == filepath.VolumeName(c.BaseDir)+string(os.PathSeparator) || c.BaseDir == string(os.PathSeparator) {
		return Config{}, errors.New("base_dir cannot be a filesystem root")
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return Config{}, fmt.Errorf("invalid listen address: %w", err)
	}
	if c.AuthTokenEnv != "" {
		c.Token = os.Getenv(c.AuthTokenEnv)
	}
	if c.Token == "" && !isLoopback(host) {
		return Config{}, errors.New("a non-empty auth token is required on non-loopback listeners")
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
	for _, origin := range c.AllowedOrigins {
		if origin != "*" && !strings.HasPrefix(origin, "http://") && !strings.HasPrefix(origin, "https://") {
			return Config{}, errors.New("allowed origins must be HTTP(S) origins")
		}
	}
	return c, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}
