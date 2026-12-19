package files

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
func TestConditionalWriteAndNoClobber(t *testing.T) {
	root := t.TempDir()
	s := Store{Root: root, MaxBytes: 1024}
	if err := s.Write("value", "original", "", false, false); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteConditionalContext(context.Background(), "value", "changed", "", true, false, strings.Repeat("0", 64)); err == nil {
		t.Fatal("mismatched expected hash accepted")
	}
	got, err := s.Read("value", "")
	if err != nil || got != "original" {
		t.Fatalf("failed conditional write changed file: %q %v", got, err)
	}
	sum := sha256.Sum256([]byte("original"))
	expected := hex.EncodeToString(sum[:])
	if err := s.WriteConditionalContext(context.Background(), "value", "updated", "", true, false, expected); err != nil {
		t.Fatal(err)
	}
	got, err = s.Read("value", "")
	if err != nil || got != "updated" {
		t.Fatalf("updated file=%q err=%v", got, err)
	}
	if err := s.WriteConditionalContext(context.Background(), "new", "x", "", true, false, expected); err == nil {
		t.Fatal("conditional write created missing file")
	}
	if err := s.WriteConditionalContext(context.Background(), "value", "x", "", false, false, expected); err == nil {
		t.Fatal("expected hash accepted without overwrite")
	}
	if err := s.Write("value", "clobber", "", false, false); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("no-clobber behavior changed: %v", err)
	}
}

func TestTrashRestoreAndInternalExclusion(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("reversible"), 0600); err != nil {
		t.Fatal(err)
	}
	s := Store{Root: root, MaxBytes: 1024, MaxEntries: 20}
	id, err := s.TrashContext(context.Background(), "hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 32 {
		t.Fatalf("unexpected opaque ID %q", id)
	}
	if _, err := os.Stat(filepath.Join(root, "hello.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("source remains: %v", err)
	}
	entries, err := s.List("", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Path, ".mcp-trash") {
			t.Fatalf("trash leaked into list: %+v", e)
		}
	}
	if _, err := s.Resolve(".mcp-trash/"+id+".data", false); !errors.Is(err, ErrOutside) {
		t.Fatalf("internal trash path exposed: %v", err)
	}
	if mode, err := os.Stat(filepath.Join(root, ".mcp-trash")); err != nil || mode.Mode().Perm() != 0700 {
		t.Fatalf("trash directory mode: %v %v", mode, err)
	}
	if _, err := s.RestoreContext(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, "hello.txt"))
	if err != nil || string(got) != "reversible" {
		t.Fatalf("restored content %q %v", got, err)
	}
}

func TestRestoreNoClobberAndInvalidID(t *testing.T) {
	root := t.TempDir()
	s := Store{Root: root, MaxBytes: 100}
	if err := os.WriteFile(filepath.Join(root, "f"), []byte("saved"), 0600); err != nil {
		t.Fatal(err)
	}
	id, err := s.TrashContext(context.Background(), "f")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "f"), []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RestoreContext(context.Background(), id); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("restore overwrote destination: %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(root, "f"))
	if string(got) != "new" {
		t.Fatalf("destination changed: %q", got)
	}
	if _, err := s.RestoreContext(context.Background(), "../bad"); err == nil {
		t.Fatal("accepted invalid ID")
	}
}
