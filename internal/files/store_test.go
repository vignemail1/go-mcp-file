package files

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestLifecycleAndTraversal(t *testing.T) {
	s := Store{Root: t.TempDir(), MaxBytes: 1024, MaxEntries: 10}
	if err := os.Mkdir(filepath.Join(s.Root, "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Write("a/b.txt", "hello", "", false, false); err != nil {
		t.Fatal(err)
	}
	got, err := s.Read("a/b.txt", "")
	if err != nil || got != "hello" {
		t.Fatalf("read=%q %v", got, err)
	}
	entries, err := s.List("", true)
	if err != nil || len(entries) != 2 {
		t.Fatalf("list=%v %v", entries, err)
	}
	for _, p := range []string{"../secret", "/etc/passwd", "a/../../secret", ""} {
		if _, err := s.Resolve(p, false); !errors.Is(err, ErrOutside) {
			t.Errorf("%q was not rejected: %v", p, err)
		}
	}
	if err := s.Write("a/b.txt", "x", "", false, false); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("expected exists, got %v", err)
	}
	if err := s.Delete("a/b.txt"); err != nil {
		t.Fatal(err)
	}
}
func TestSymlinkDenied(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privileges")
	}
	root, outside := t.TempDir(), t.TempDir()
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("no"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	s := Store{Root: root, MaxBytes: 10, MaxEntries: 10}
	if _, err := s.Read("link", ""); !errors.Is(err, ErrOutside) {
		t.Fatalf("expected link denial, got %v", err)
	}
}
