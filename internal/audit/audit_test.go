package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAuditFieldsAndRedaction(t *testing.T) {
	var b bytes.Buffer
	l := &Logger{out: &b, key: []byte("key")}
	token := "secret-token"
	l.Record(Event{Operation: "read", RequestID: 7, ClientAddress: "127.0.0.1", Caller: l.Fingerprint(token), Path: "docs/a.txt", Outcome: "success", Bytes: 3})
	line := strings.TrimSpace(b.String())
	var got map[string]any
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"timestamp", "operation", "request_id", "client_address", "caller", "path", "outcome", "bytes"} {
		if _, ok := got[k]; !ok {
			t.Errorf("missing %s", k)
		}
	}
	if strings.Contains(line, token) || strings.Contains(line, "/home/") || strings.Contains(line, "file content") {
		t.Fatalf("sensitive data in audit: %s", line)
	}
	if got["path"] != "docs/a.txt" || got["outcome"] != "success" {
		t.Fatalf("unexpected event: %s", line)
	}
}
func TestAuditDeniedAndSafePath(t *testing.T) {
	var b bytes.Buffer
	l := &Logger{out: &b}
	l.Record(Event{Operation: "write", Path: "../x", Outcome: "denied", ErrorCode: "permission_denied"})
	if !strings.Contains(b.String(), "permission_denied") || !strings.Contains(b.String(), "../x") {
		t.Fatal(b.String())
	}
	for _, p := range []string{"/etc/passwd", "C:\\secret"} {
		if SafePath(p) != "[invalid]" {
			t.Errorf("path %q: %q", p, SafePath(p))
		}
	}
}
func TestAuditFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not expose POSIX file mode permissions")
	}
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, e := Open(p)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	if e = os.Chmod(p, 0644); e != nil {
		t.Fatal(e)
	}
	l, e = Open(p)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	st, e := os.Stat(p)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("mode=%v err=%v", st.Mode(), e)
	}
}
