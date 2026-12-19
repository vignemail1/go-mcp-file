package files

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResourcesBoundedEncodedBinaryAndConfined(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hello world.txt"), []byte("bonjour"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "raw.bin"), []byte{0xff, 0, 1}, 0600); err != nil {
		t.Fatal(err)
	}
	s := Store{Root: root, MaxBytes: 16, DiskSlots: make(chan struct{}, 1)}
	uri, err := ResourceURI("hello world.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(uri, "hello%20world.txt") {
		t.Fatalf("URI %q", uri)
	}
	b, typ, binary, err := s.ReadResourceContext(context.Background(), uri)
	if err != nil || string(b) != "bonjour" || binary || !strings.HasPrefix(typ, "text/") {
		t.Fatalf("read %q %q %v %v", b, typ, binary, err)
	}
	b, _, binary, err = s.ReadResourceContext(context.Background(), "mcp-file:///raw.bin")
	if err != nil || !binary || len(b) != 3 {
		t.Fatalf("binary %v %v", b, err)
	}
	for _, bad := range []string{"file:///etc/passwd", "mcp-file://host/secret", "mcp-file:///../secret", "mcp-file:///%2e%2e/secret", "mcp-file:///x?q=1"} {
		if _, _, _, err = s.ReadResourceContext(context.Background(), bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err = ResourceURI("../secret"); err == nil {
		t.Fatal("encoded traversal")
	}
	s.MaxBytes = 2
	if _, _, _, err = s.ReadResourceContext(context.Background(), uri); err == nil {
		t.Fatal("accepted oversized resource")
	}
	if err = os.Symlink(filepath.Join(root, "raw.bin"), filepath.Join(root, "link")); err == nil {
		if _, _, _, err = s.ReadResourceContext(context.Background(), "mcp-file:///link"); err == nil {
			t.Fatal("followed symlink")
		}
	}
}
