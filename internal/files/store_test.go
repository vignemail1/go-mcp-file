package files

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPathsAndSymlinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "safe.txt"), []byte("ok"), 0600); err != nil { t.Fatal(err) }
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("no"), 0600); err != nil { t.Fatal(err) }
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil { t.Skipf("symlink unavailable: %v", err) }
	store, err := NewStore(root)
	if err != nil { t.Fatal(err) }
	if _, err := store.Read("safe.txt", 0, 10); err != nil { t.Fatal(err) }
	if _, err := store.Read("../safe.txt", 0, 10); err == nil { t.Fatal("traversal accepted") }
	if _, err := store.Read("link/secret.txt", 0, 10); err == nil { t.Fatal("symlink escape accepted") }
	if _, err := store.Read("missing.txt", 0, 10); err == nil { t.Fatal("missing file accepted") }
}

func TestRootScopedStoresAreIndependent(t *testing.T) {
	rootA, rootB := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(rootA, "same.txt"), []byte("A"), 0600); err != nil { t.Fatal(err) }
	if err := os.WriteFile(filepath.Join(rootB, "same.txt"), []byte("B"), 0600); err != nil { t.Fatal(err) }
	storeA, err := NewStore(rootA); if err != nil { t.Fatal(err) }
	storeB, err := NewStore(rootB); if err != nil { t.Fatal(err) }
	gotA, err := storeA.Read("same.txt", 0, 10); if err != nil { t.Fatal(err) }
	gotB, err := storeB.Read("same.txt", 0, 10); if err != nil { t.Fatal(err) }
	if string(gotA.Data)!="A" || string(gotB.Data)!="B" { t.Fatalf("stores crossed roots: %q %q",gotA.Data,gotB.Data) }
}
