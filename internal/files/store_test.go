package files

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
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
		t.Fatalf("Read = %q, %v", got, err)
	}
	if err := s.Write("../escape", "x", "", false, false); !errors.Is(err, ErrOutside) {
		t.Fatalf("traversal error = %v", err)
	}
	entries, err := s.List("", true)
	if err != nil || len(entries) != 2 {
		t.Fatalf("List = %#v, %v", entries, err)
	}
	if err := s.Write("a/b.txt", "changed", "", false, false); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("collision = %v", err)
	}
}

func TestDirectoryMoveCopyConfined(t *testing.T) {
	s := Store{Root: t.TempDir(), MaxBytes: 1024, MaxStoredBytes: 4096}
	if err := s.CreateDirectoryContext(context.Background(), "a/b", false); err == nil {
		t.Fatal("created missing parents without opt-in")
	}
	if err := s.CreateDirectoryContext(context.Background(), "a/b", true); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Root, "a", "source"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.CopyContext(context.Background(), "a/source", "a/copy", false); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(s.Root, "a", "copy")); err != nil || string(b) != "payload" {
		t.Fatalf("copy = %q, %v", b, err)
	}
	if err := s.CopyContext(context.Background(), "a/source", "a/copy", false); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("copy collision = %v", err)
	}
	if err := s.MoveContext(context.Background(), "a/source", "a/b/moved", false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.Root, "a", "source")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("source after move: %v", err)
	}
	if err := s.MoveContext(context.Background(), "a/copy", "a/b/moved", false); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("move collision = %v", err)
	}
	if err := s.CopyContext(context.Background(), "../escape", "x", false); !errors.Is(err, ErrOutside) {
		t.Fatalf("traversal = %v", err)
	}
	if err := os.Symlink(filepath.Join(s.Root, "a", "copy"), filepath.Join(s.Root, "link")); err == nil {
		if err := s.CopyContext(context.Background(), "link", "a/link-copy", false); !errors.Is(err, ErrOutside) {
			t.Fatalf("symlink source = %v", err)
		}
	}
	if err := s.CopyContext(context.Background(), "a", "a/dir-copy", false); err == nil {
		t.Fatal("copied a directory")
	}
}

func TestCopyLimitsAndCancellation(t *testing.T) {
	s := Store{Root: t.TempDir(), MaxBytes: 3}
	if err := os.WriteFile(filepath.Join(s.Root, "big"), []byte("four"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.CopyContext(context.Background(), "big", "copy", false); err == nil {
		t.Fatal("copied oversized file")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.CreateDirectoryContext(ctx, "cancelled", false); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel = %v", err)
	}
}
