package files

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

func TestListDepthAndWorkLimits(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a", "b", "f"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	s := Store{Root: root, MaxEntries: 10, MaxDepth: 1, MaxWork: 20}
	got, err := s.List("", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "a" {
		t.Fatalf("depth result: %+v", got)
	}
	s.MaxWork = 1
	if _, err = s.List("", true); err == nil {
		t.Fatal("expected work bound")
	}
}

func TestSymlinkTraversalDeniedForAllOperations(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privileges")
	}
	root, outside := t.TempDir(), t.TempDir()
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("do not touch"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	s := Store{Root: root, MaxBytes: 1024, MaxEntries: 10}
	if _, err := s.Read("escape/secret", ""); !errors.Is(err, ErrOutside) {
		t.Errorf("read followed symlink: %v", err)
	}
	if err := s.Write("escape/new", "bad", "", false, false); !errors.Is(err, ErrOutside) {
		t.Errorf("write followed symlink: %v", err)
	}
	if err := s.Delete("escape/secret"); !errors.Is(err, ErrOutside) {
		t.Errorf("delete followed symlink: %v", err)
	}
	if got, err := os.ReadFile(secret); err != nil || string(got) != "do not touch" {
		t.Fatalf("outside target changed: %q, %v", got, err)
	}
}

func FuzzResolveStaysWithinRoot(f *testing.F) {
	for _, seed := range []string{"file.txt", "a/b", "../outside", "/etc/passwd", `C:\\outside`, "a/../../b", "", ".", "..", "a\\b"} {
		f.Add(seed)
	}
	root := f.TempDir()
	s := Store{Root: root}
	f.Fuzz(func(t *testing.T, name string) {
		resolved, err := s.Resolve(name, true)
		if err != nil {
			return
		}
		rel, err := filepath.Rel(root, resolved)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
			t.Fatalf("Resolve(%q) escaped root: %q (%v)", name, resolved, err)
		}
	})
}
