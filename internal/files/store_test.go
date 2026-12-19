package files

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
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

func TestSensitivePolicyDirectOperationsAndOverrides(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{".env", ".env.local", ".git/config", "nested/.git/config", "id_rsa", "nested/private.pem", "nested/ok.txt"} {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("sensitive"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := Store{Root: root, MaxBytes: 1024, MaxEntries: 100, MaxDepth: 10, MaxWork: 1000, DiskSlots: make(chan struct{}, 4)}
	for _, name := range []string{".env", ".env.local", ".git/config", "nested/.git/config", "id_rsa", "nested/private.pem"} {
		if _, err := s.ReadContext(context.Background(), name, "utf8"); err == nil {
			t.Errorf("read allowed %s", name)
		}
		if _, err := s.StatContext(context.Background(), name, false); err == nil {
			t.Errorf("stat allowed %s", name)
		}
		if err := s.WriteContext(context.Background(), name, "x", "utf8", true, false); err == nil {
			t.Errorf("write allowed %s", name)
		}
		if _, _, _, err := s.ReadResourceContext(context.Background(), "mcp-file:///"+strings.ReplaceAll(name, " ", "%20")); err == nil {
			t.Errorf("resource read allowed %s", name)
		}
	}
	if err := s.WriteContext(context.Background(), "escape/.env", "x", "utf8", false, true); err == nil {
		t.Fatal("created denied through new parent")
	}
	if err := s.WriteContext(context.Background(), "escape/secret.txt", "x", "utf8", false, true); err == nil {
		t.Fatal("created excluded path through new parent")
	}
	if err := s.CreateDirectoryContext(context.Background(), "escape/.git", true); err == nil {
		t.Fatal("created denied directory through new parent")
	}
	if err := s.WriteContext(context.Background(), "from-ok.txt", "x", "utf8", false, false); err != nil {
		t.Fatal(err)
	}
	if err := s.MoveContext(context.Background(), "from-ok.txt", "nested/.env", true); err == nil {
		t.Fatal("moved into denied destination")
	}
	if err := s.CopyContext(context.Background(), "nested/ok.txt", "nested/.git/created", true); err == nil {
		t.Fatal("copied into denied destination")
	}
	page, err := s.ListPageContext(context.Background(), "", true, 2, "")
	if err != nil {
		t.Fatal(err)
	}
	all := append([]Entry{}, page.Entries...)
	cursor := page.NextCursor
	for cursor != "" {
		page, err = s.ListPageContext(context.Background(), "", true, 2, cursor)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, page.Entries...)
		cursor = page.NextCursor
	}
	for _, e := range all {
		if s.Policy.Denied(e.Path) {
			t.Errorf("listing exposed denied %s", e.Path)
		}
	}
	if _, err = s.SearchFilesContext(context.Background(), "", "*", 100); err != nil {
		t.Fatal(err)
	}
	matches, err := s.SearchFilesContext(context.Background(), "", "*", 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range matches.Results {
		if s.Policy.Denied(m.Path) {
			t.Errorf("search exposed %s", m.Path)
		}
	}
	content, err := s.SearchContentContext(context.Background(), "", "sensitive", 100, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range content.Results {
		if s.Policy.Denied(m.Path) {
			t.Errorf("content search exposed %s", m.Path)
		}
	}
	id, err := s.TrashContext(context.Background(), "nested/ok.txt")
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt an otherwise valid trash record to verify restore independently rechecks destination policy.
	metaPath := filepath.Join(root, ".mcp-trash", id+".json")
	b, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	var meta trashMetadata
	if err = json.Unmarshal(b, &meta); err != nil {
		t.Fatal(err)
	}
	meta.OriginalPath = ".env"
	b, _ = json.Marshal(meta)
	if err = os.WriteFile(metaPath, b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RestoreContext(context.Background(), id); err == nil {
		t.Fatal("restored to denied destination")
	}
}

func TestPolicyIncludePrecedenceAndSensitiveOverride(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{"docs/a.txt", "docs/b.bin", "docs/private.pem", "other/a.txt", ".env"} {
		p := filepath.Join(root, filepath.FromSlash(n))
		_ = os.MkdirAll(filepath.Dir(p), 0700)
		_ = os.WriteFile(p, []byte("x"), 0600)
	}
	s := Store{Root: root, MaxBytes: 10, MaxEntries: 100, MaxDepth: 10, MaxWork: 1000, Policy: Policy{Include: []string{"docs/**/*.txt"}, Exclude: []string{"docs/private.pem"}}}
	if _, err := s.Read("docs/a.txt", "utf8"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"docs/b.bin", "docs/private.pem", "other/a.txt", ".env"} {
		if _, err := s.Read(n, "utf8"); err == nil {
			t.Errorf("allowed %s", n)
		}
	}
	if err := s.Policy.Validate(); err != nil {
		t.Fatal(err)
	}
	s.Policy = Policy{AllowSensitiveFiles: true}
	if _, err := s.Read(".env", "utf8"); err != nil {
		t.Fatalf("explicit override failed: %v", err)
	}
	s.Policy = Policy{AllowSensitiveFiles: true, Exclude: []string{".env"}}
	if _, err := s.Read(".env", "utf8"); err == nil {
		t.Fatal("override bypassed explicit exclude")
	}
}

func TestRootPolicyAndTrashIsolation(t *testing.T) {
	rootA, rootB := t.TempDir(), t.TempDir()
	for root, content := range map[string]string{rootA: "secret-a", rootB: "secret-b"} {
		if err := os.WriteFile(filepath.Join(root, "private.txt"), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	newStore := func(root string, exclude []string) Store {
		return Store{Root: root, MaxBytes: 1024, MaxEntries: 100, MaxDepth: 10, MaxWork: 1000, Policy: Policy{Exclude: exclude}}
	}
	a, b := newStore(rootA, []string{"private.txt"}), newStore(rootB, nil)
	if _, err := a.StatContext(context.Background(), "private.txt", false); err == nil {
		t.Fatal("root A exclusion did not apply")
	}
	if _, err := b.StatContext(context.Background(), "private.txt", false); err != nil {
		t.Fatalf("root A exclusion leaked to root B: %v", err)
	}
	id, err := b.TrashContext(context.Background(), "private.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.RestoreContext(context.Background(), id); err == nil {
		t.Fatal("root A restored root B trash ID")
	}
	if _, err := os.Stat(filepath.Join(rootA, ".mcp-trash")); !os.IsNotExist(err) {
		t.Fatalf("trash leaked into root A: %v", err)
	}
	if _, err := b.RestoreContext(context.Background(), id); err != nil {
		t.Fatalf("root B could not restore its own trash: %v", err)
	}
}
