package files

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

var ErrOutside = errors.New("path is outside base_dir or traverses a symbolic link")
var ErrInsufficientSpace = errors.New("insufficient free space")

type Store struct {
	Root           string
	MaxBytes       int64
	MaxEntries     int
	MaxDepth       int
	MaxWork        int
	MaxStoredBytes int64
	MinFreeBytes   int64
	DiskSlots      chan struct{}
	slotOnce       *sync.Once
}
type Entry struct {
	Path      string `json:"path"`
	Directory bool   `json:"directory"`
	Size      int64  `json:"size"`
}

func (s Store) Resolve(name string, allowMissingLeaf bool) (string, error) {
	name = strings.ReplaceAll(name, "\\", "/")
	if name == "" || strings.ContainsRune(name, 0) || strings.HasPrefix(name, "/") || filepath.IsAbs(filepath.FromSlash(name)) {
		return "", ErrOutside
	}
	clean := filepath.Clean(filepath.FromSlash(name))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", ErrOutside
	}
	parts := strings.Split(clean, string(os.PathSeparator))
	cur := s.Root
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			if allowMissingLeaf && i == len(parts)-1 && errors.Is(err, fs.ErrNotExist) {
				return cur, nil
			}
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", ErrOutside
		}
		if i < len(parts)-1 && !info.IsDir() {
			return "", fmt.Errorf("%s is not a directory", part)
		}
	}
	return cur, nil
}

func (s Store) acquire(ctx context.Context) error {
	if s.DiskSlots == nil {
		return nil
	}
	select {
	case s.DiskSlots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s Store) release() {
	if s.DiskSlots != nil {
		<-s.DiskSlots
	}
}
func (s Store) Read(name, encoding string) (string, error) {
	return s.ReadContext(context.Background(), name, encoding)
}
func (s Store) ReadContext(ctx context.Context, name, encoding string) (string, error) {
	if err := s.acquire(ctx); err != nil {
		return "", err
	}
	defer s.release()
	p, err := s.Resolve(name, false)
	if err != nil {
		return "", err
	}
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", errors.New("path is not a regular file")
	}
	if st.Size() > s.MaxBytes {
		return "", fmt.Errorf("file exceeds %d bytes", s.MaxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, s.MaxBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > s.MaxBytes {
		return "", errors.New("file grew beyond the configured limit")
	}
	if encoding == "base64" {
		return base64.StdEncoding.EncodeToString(data), nil
	}
	return string(data), nil
}

func (s Store) List(name string, recursive bool) ([]Entry, error) {
	return s.ListContext(context.Background(), name, recursive)
}
func (s Store) ListContext(ctx context.Context, name string, recursive bool) ([]Entry, error) {
	if err := s.acquire(ctx); err != nil {
		return nil, err
	}
	defer s.release()
	root := s.Root
	if name != "" && name != "." {
		var err error
		root, err = s.Resolve(name, false)
		if err != nil {
			return nil, err
		}
	}
	st, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, errors.New("path is not a directory")
	}
	entries := make([]Entry, 0)
	work := 0
	walk := func(p string, d fs.DirEntry, err error) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		work++
		if s.MaxWork > 0 && work > s.MaxWork {
			return errors.New("listing work limit exceeded")
		}
		relDepth, _ := filepath.Rel(root, p)
		depth := 0
		if relDepth != "." {
			depth = len(strings.Split(relDepth, string(os.PathSeparator)))
		}
		if s.MaxDepth > 0 && depth > s.MaxDepth {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(s.Root, p)
		if err != nil {
			return err
		}
		if rel != "." {
			if len(entries) >= s.MaxEntries {
				return io.EOF
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			entries = append(entries, Entry{Path: filepath.ToSlash(rel), Directory: d.IsDir(), Size: info.Size()})
		}
		if p == root && !recursive {
			return filepath.SkipDir
		}
		return nil
	}
	err = filepath.WalkDir(root, walk)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, err
}

func (s Store) Write(name, content, encoding string, overwrite, createParents bool) error {
	return s.WriteContext(context.Background(), name, content, encoding, overwrite, createParents)
}
func (s Store) WriteContext(ctx context.Context, name, content, encoding string, overwrite, createParents bool) error {
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer s.release()
	data := []byte(content)
	if encoding == "base64" {
		var err error
		data, err = base64.StdEncoding.DecodeString(content)
		if err != nil {
			return fmt.Errorf("invalid base64: %w", err)
		}
	}
	if int64(len(data)) > s.MaxBytes {
		return fmt.Errorf("content exceeds %d bytes", s.MaxBytes)
	}
	if s.MaxStoredBytes > 0 {
		used, e := directoryBytes(s.Root)
		if e != nil {
			return e
		}
		existing := int64(0)
		if p0, e := s.Resolve(name, false); e == nil {
			if st, e := os.Stat(p0); e == nil {
				existing = st.Size()
			}
		}
		if used-existing+int64(len(data)) > s.MaxStoredBytes {
			return errors.New("storage quota exceeded")
		}
	}
	if s.MinFreeBytes > 0 {
		if e := checkFreeSpace(s.Root, s.MinFreeBytes+int64(len(data))); e != nil {
			return e
		}
	}
	p, err := s.Resolve(name, true)
	if err != nil {
		return err
	}
	if createParents {
		if err := s.mkdirs(filepath.Dir(p)); err != nil {
			return err
		}
	}
	parentInfo, err := os.Lstat(filepath.Dir(p))
	if err != nil || !parentInfo.IsDir() {
		return errors.New("parent directory does not exist")
	}
	if info, err := os.Lstat(p); err == nil {
		if !overwrite {
			return fs.ErrExist
		}
		if !info.Mode().IsRegular() {
			return errors.New("destination is not a regular file")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".mcp-write-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		tmp.Close()
		if !ok {
			os.Remove(tmpName)
		}
	}()
	if err = tmp.Chmod(0o600); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if !overwrite {
		err = os.Link(tmpName, p)
		if err == nil {
			err = os.Remove(tmpName)
		}
	} else {
		err = os.Rename(tmpName, p)
	}
	if err != nil {
		return err
	}
	ok = true
	return nil
}

func (s Store) mkdirs(dir string) error {
	rel, err := filepath.Rel(s.Root, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return ErrOutside
	}
	cur := s.Root
	if rel == "." {
		return nil
	}
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			if err = os.Mkdir(cur, 0o700); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return ErrOutside
		}
	}
	return nil
}

func (s Store) Delete(name string) error { return s.DeleteContext(context.Background(), name) }
func (s Store) DeleteContext(ctx context.Context, name string) error {
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer s.release()
	p, err := s.Resolve(name, false)
	if err != nil {
		return err
	}
	info, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("only regular files can be deleted")
	}
	return os.Remove(p)
}

func directoryBytes(root string) (int64, error) {
	var total int64
	err := filepath.WalkDir(root, func(_ string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.Type().IsRegular() {
			i, e := d.Info()
			if e != nil {
				return e
			}
			total += i.Size()
		}
		return nil
	})
	return total, err
}
