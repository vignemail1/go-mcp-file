package files

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var ErrOutside = errors.New("path is outside base_dir or traverses a symbolic link")

type Store struct {
	Root       string
	MaxBytes   int64
	MaxEntries int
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

func (s Store) Read(name, encoding string) (string, error) {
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
	walk := func(p string, d fs.DirEntry, err error) error {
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

func (s Store) Delete(name string) error {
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
