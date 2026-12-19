package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func jsonString(t *testing.T, value string) string {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func loadConfig(t *testing.T, extra string) (Config, error) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(t.TempDir(), "config.json")
	body := `{"base_dir":` + jsonString(t, root) + `,"listen":"127.0.0.1:8080"` + extra + `}`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}
func TestStdioConfigIgnoresHTTPSettingsAndDisablesMetrics(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(t.TempDir(), "config.json")
	body := `{"base_dir":` + jsonString(t, root) + `,"listen":"not-an-http-address","auth_token_env":"MISSING_STDIO_TOKEN","allowed_origins":["invalid-origin"],"metrics":{"enabled":true,"listen":"not-an-address"},"max_connections":-1,"requests_per_minute":-1,"trusted_proxy_cidrs":["not-a-cidr"]}`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadForStdio(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Metrics.Enabled {
		t.Fatal("metrics must be disabled for stdio transport")
	}
	if c.MaxConcurrentDiskOps != 8 || c.MaxListDepth != 16 || c.MaxListWork != 10000 {
		t.Fatalf("stdio file-operation defaults not applied: %+v", c)
	}
}

func TestPermissionsDefaultsAndOverrides(t *testing.T) {
	c, err := loadConfig(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Permissions.Read || !c.Permissions.List || !c.Permissions.Write || !c.Permissions.Delete {
		t.Fatalf("unexpected defaults: %+v", c.Permissions)
	}
	c, err = loadConfig(t, `,"read_only":true,"permissions":{"read":true,"list":true,"write":false,"delete":false}`)
	if err != nil || !c.ReadOnly || c.Permissions.Write || c.Permissions.Delete {
		t.Fatalf("config=%+v err=%v", c, err)
	}
}
func TestPermissionsRejectContradictoryReadOnly(t *testing.T) {
	_, err := loadConfig(t, `,"read_only":true,"permissions":{"read":true,"list":true,"write":true,"delete":false}`)
	if err == nil || !strings.Contains(err.Error(), "read_only") {
		t.Fatalf("expected read_only contradiction error, got %v", err)
	}
}

func TestResourceLimitsDefaultsAndValidation(t *testing.T) {
	c, err := loadConfig(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.MaxRequestBodyBytes != 4<<20 || c.MaxSessions != 128 || c.MaxConcurrentDiskOps != 8 || c.MaxListDepth != 16 {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	_, err = loadConfig(t, `,"max_connections":-1`)
	if err == nil {
		t.Fatal("accepted negative connection cap")
	}
	_, err = loadConfig(t, `,"trusted_proxy_cidrs":["not-a-cidr"]`)
	if err == nil {
		t.Fatal("accepted invalid proxy CIDR")
	}
}

func TestFilePolicyConfigValidation(t *testing.T) {
	c, err := loadConfig(t, `,"include_files":["docs/**/*.txt"],"exclude_files":["private/**"],"allow_sensitive_files":true`)
	if err != nil || len(c.IncludeFiles) != 1 || len(c.ExcludeFiles) != 1 || !c.AllowSensitiveFiles {
		t.Fatalf("config=%+v err=%v", c, err)
	}
	for _, bad := range []string{`"../secret"`, `"/absolute"`, `"foo\\bar"`, `"[bad"`, `"a/**b"`} {
		_, err = loadConfig(t, `,"include_files":[`+bad+`]`)
		if err == nil {
			t.Errorf("accepted invalid policy glob %s", bad)
		}
	}
}

func TestMetricsListenerLoopbackValidation(t *testing.T) {
	c, err := loadConfig(t, `,"metrics":{"enabled":true}`)
	if err != nil || c.Metrics.Listen != "127.0.0.1:9090" {
		t.Fatalf("config=%+v err=%v", c.Metrics, err)
	}
	for _, addr := range []string{"0.0.0.0:9090", "localhost:9090", `127.0.0.1\\evil:9090`, `127.0.0.1:9090\\evil`} {
		_, err := loadConfig(t, `,"metrics":{"enabled":true,"listen":"`+addr+`"}`)
		if err == nil {
			t.Errorf("accepted unsafe metrics listener %q", addr)
		}
	}
	c, err = loadConfig(t, `,"metrics":{"enabled":false,"listen":"invalid"}`)
	if err != nil || c.Metrics.Enabled {
		t.Fatalf("disabled metrics should be inert: %+v %v", c.Metrics, err)
	}
}

func TestListenAddressValidationRejectsBackslashAndMalformedVariants(t *testing.T) {
	for _, addr := range []string{`127.0.0.1\\evil:8080`, `127.0.0.1:8080\\evil`, `[127.0.0.1:8080`, `127.0.0.1:abc`, `127.0.0.1:65536`, `localhost:8080`} {
		_, err := loadConfig(t, `,"listen":"`+addr+`"`)
		if err == nil {
			t.Errorf("accepted unsafe listener address %q", addr)
		}
	}
	for _, addr := range []string{`127.0.0.1:8080`, `[::1]:8080`} {
		if _, err := loadConfig(t, `,"listen":"`+addr+`"`); err != nil {
			t.Errorf("rejected explicit loopback address %q: %v", addr, err)
		}
	}
}

func TestLegacyBaseDirBecomesDefaultRoot(t *testing.T) {
	c, err := loadConfig(t, "")
	if err != nil || len(c.Roots) != 1 || c.Roots[0].ID != "default" || c.DefaultRoot != "default" || c.Roots[0].Path != c.BaseDir {
		t.Fatalf("config=%+v err=%v", c, err)
	}
}

func TestMultipleRootsAndPolicies(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	body := `{"roots":[{"id":"docs","path":` + jsonString(t, a) + `,"include_files":["public/**"],"exclude_files":["public/private/**"]},{"id":"archive","path":` + jsonString(t, b) + `,"access":{"read":true,"list":true,"write":false,"delete":false}}],"default_root":"archive","listen":"127.0.0.1:8080"}`
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.DefaultRoot != "archive" || len(c.Roots) != 2 || c.Roots[0].IncludeFiles[0] != "public/**" || c.Roots[1].Access.Write {
		t.Fatalf("unexpected config %+v", c)
	}
}

func TestRootIDsRejectAmbiguousAndReservedValues(t *testing.T) {
	root := t.TempDir()
	for _, ids := range [][]string{{"data", "DATA"}, {"."}, {".."}, {"@main"}, {"mcp-file"}, {"a/b"}, {"a b"}, {".hidden"}} {
		rs := ""
		for _, id := range ids {
			rs += `{"id":"` + id + `","path":` + jsonString(t, root) + `},`
		}
		rs = strings.TrimSuffix(rs, ",")
		body := `{"roots":[` + rs + `],"listen":"127.0.0.1:8080"}`
		p := filepath.Join(t.TempDir(), "config.json")
		_ = os.WriteFile(p, []byte(body), 0600)
		if _, err := Load(p); err == nil {
			t.Errorf("accepted IDs %q", ids)
		}
	}
}

func TestRootPathRequiresAbsoluteAndNoLegacyMix(t *testing.T) {
	for _, body := range []string{`{"roots":[{"id":"a","path":"relative"}],"listen":"127.0.0.1:8080"}`, `{"base_dir":"/tmp","roots":[{"id":"a","path":"/tmp"}],"listen":"127.0.0.1:8080"}`} {
		p := filepath.Join(t.TempDir(), "config.json")
		_ = os.WriteFile(p, []byte(body), 0600)
		if _, err := Load(p); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}
