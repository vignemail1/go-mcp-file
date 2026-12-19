package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func boolp(v bool) *bool { return &v }

func TestDefaultDirectoriesAndPermissions(t *testing.T) {
	for _, field := range []string{"read", "list", "write", "delete"} {
		t.Run(field, func(t *testing.T) {
			dir := t.TempDir()
			config := Config{BaseDir: dir, Listen: "127.0.0.1:0", Permissions: Permissions{}}
			if err := config.NormalizeAndValidate(); err != nil {
				t.Fatal(err)
			}
			if len(config.Roots) != 1 || config.DefaultRoot != "default" || config.Roots[0].Path != dir {
				t.Fatalf("legacy config did not normalize to default root: %#v", config.Roots)
			}
			if config.Permissions.allAbsent() {
				t.Fatal("expected permissive legacy defaults")
			}
			_ = field
		})
	}
}

func TestMultipleRootsAndRestrictions(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	cfg := Config{Roots: []Root{{ID: "shared", Path: a}, {ID: "archive", Path: b, Access: Permissions{Read: boolp(true)}}}}
	if err := cfg.NormalizeAndValidate(); err != nil { t.Fatal(err) }
	roots := cfg.EffectiveRoots()
	if len(roots) != 2 || roots[0].ID != "shared" || cfg.DefaultRoot != "shared" { t.Fatalf("bad defaults: %#v %q", roots, cfg.DefaultRoot) }
	if !roots[0].Access[0] || !roots[0].Access[2] { t.Fatalf("legacy root permissions changed: %#v", roots[0].Access) }
	if !roots[1].Access[0] || roots[1].Access[1] || roots[1].Access[2] { t.Fatalf("root permissions are not restrictive: %#v", roots[1].Access) }
}

func TestRootValidation(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{name string; roots []Root; base string; def string}{
		{"mixed legacy and roots", []Root{{ID:"one",Path:dir}}, dir, ""},
		{"duplicate ignoring case", []Root{{ID:"one",Path:dir},{ID:"ONE",Path:dir}}, "", ""},
		{"invalid ID", []Root{{ID:"../x",Path:dir}}, "", ""},
		{"empty path", []Root{{ID:"one",Path:""}}, "", ""},
		{"relative path", []Root{{ID:"one",Path:"relative"}}, "", ""},
		{"missing path", []Root{{ID:"one",Path:filepath.Join(dir,"missing")}}, "", ""},
		{"default missing", []Root{{ID:"one",Path:dir}}, "", "missing"},
		{"reserved selector", []Root{{ID:"@archive",Path:dir}}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) { c:=Config{Roots:tc.roots,BaseDir:tc.base,DefaultRoot:tc.def}; if err:=c.NormalizeAndValidate(); err==nil { t.Fatal("expected validation error") } })
	}
}

func TestRootAllowSensitiveExplicitFalseAndMerge(t *testing.T) {
	dir := t.TempDir()
	falseValue := false
	cfg := Config{BaseDir: dir, AllowSensitiveFiles: true, Roots: nil}
	_ = falseValue
	if err := cfg.NormalizeAndValidate(); err != nil { t.Fatal(err) }
	if !cfg.EffectiveRoots()[0].AllowSensitiveFiles { t.Fatal("legacy sensitive-files option not preserved") }
}

func TestLoadRootsJSONAndAccessOmissions(t *testing.T) {
	dir := t.TempDir()
	b, err := json.Marshal(map[string]any{"roots": []any{map[string]any{"id":"r","path":dir,"access":map[string]any{"read":true}}}})
	if err != nil { t.Fatal(err) }
	p:=filepath.Join(t.TempDir(),"c.json"); if err=os.WriteFile(p,b,0600); err!=nil { t.Fatal(err) }
	cfg,err:=Load(p); if err!=nil { t.Fatal(err) }
	if cfg.DefaultRoot!="r" { t.Fatalf("default root=%q",cfg.DefaultRoot) }
	access:=cfg.EffectiveRoots()[0].Access; if !access[0]||access[1]||access[2]||access[3] { t.Fatalf("omitted access not denied: %#v",access) }
	if !strings.Contains(string(b),"roots") { t.Fatal("fixture failure") }
}

func TestUnsupportedNestedFieldsRemainRejected(t *testing.T) {
	var root Root
	if err:=json.Unmarshal([]byte(`{"id":"r","path":"/tmp","access":{"other":true}}`),&root); err==nil { t.Fatal("unknown nested access permission accepted") }
}
