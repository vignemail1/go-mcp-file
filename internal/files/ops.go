package files

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// CreateDirectoryContext creates one directory, or its missing parents when requested.
func (s Store) CreateDirectoryContext(ctx context.Context, name string, createParents bool) error {
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer s.release()
	p, err := s.resolveForCreate(name, createParents)
	if err != nil {
		return err
	}
	if createParents {
		if err := s.mkdirs(filepath.Dir(p)); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Mkdir(p, 0o700); err != nil {
		return err
	}
	return nil
}

// MoveContext atomically renames a regular file inside the configured root; destination never replaces an entry.
func (s Store) MoveContext(ctx context.Context, source, destination string, createParents bool) error {
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer s.release()
	src, err := s.Resolve(source, false)
	if err != nil {
		return err
	}
	dst, err := s.resolveForCreate(destination, createParents)
	if err != nil {
		return err
	}
	if src == dst {
		return errors.New("source and destination must differ")
	}
	fi, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("source is not a regular file")
	}
	if createParents {
		if err := s.mkdirs(filepath.Dir(dst)); err != nil {
			return err
		}
	}
	if err := requireParent(filepath.Dir(dst)); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return renameNoReplace(src, dst)
}

// CopyContext copies a bounded regular file to a new path without overwriting any destination.
func (s Store) CopyContext(ctx context.Context, source, destination string, createParents bool) (retErr error) {
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer s.release()
	src, err := s.Resolve(source, false)
	if err != nil {
		return err
	}
	dst, err := s.resolveForCreate(destination, createParents)
	if err != nil {
		return err
	}
	if src == dst {
		return errors.New("source and destination must differ")
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("source is not a regular file")
	}
	if fi.Size() > s.MaxBytes {
		return fmt.Errorf("file exceeds %d bytes", s.MaxBytes)
	}
	if createParents {
		if err := s.mkdirs(filepath.Dir(dst)); err != nil {
			return err
		}
	}
	if err := requireParent(filepath.Dir(dst)); err != nil {
		return err
	}
	if s.MaxStoredBytes > 0 {
		used, err := directoryBytes(s.Root)
		if err != nil {
			return err
		}
		if used+fi.Size() > s.MaxStoredBytes {
			return errors.New("storage quota exceeded")
		}
	}
	if s.MinFreeBytes > 0 {
		if err := checkFreeSpace(s.Root, s.MinFreeBytes+fi.Size()); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".mcp-copy-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		if retErr != nil {
			_ = os.Remove(tmpName)
		} else {
			_ = os.Remove(tmpName)
		}
	}()
	if err = tmp.Chmod(0o600); err != nil {
		return err
	}
	buf := make([]byte, 64*1024)
	written := int64(0)
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		n, readErr := in.Read(buf)
		if n > 0 {
			written += int64(n)
			if written > s.MaxBytes {
				return fmt.Errorf("file exceeds %d bytes", s.MaxBytes)
			}
			if _, err = tmp.Write(buf[:n]); err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if s.MaxStoredBytes > 0 && written != fi.Size() {
		return errors.New("source changed while copying; quota cannot be verified")
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = os.Link(tmpName, dst); err != nil {
		return err
	}
	return nil
}

func requireParent(p string) error {
	st, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return fs.ErrInvalid
	}
	return nil
}

func (s Store) resolveForCreate(name string, createParents bool) (string, error) {
	p, err := s.Resolve(name, true)
	if err == nil || !createParents || !errors.Is(err, fs.ErrNotExist) {
		return p, err
	}
	n := filepath.ToSlash(name)
	if n == "" || filepath.IsAbs(filepath.FromSlash(n)) || filepath.VolumeName(n) != "" {
		return "", ErrOutside
	}
	clean := filepath.Clean(filepath.FromSlash(n))
	if clean == "." || clean == ".." || filepath.IsAbs(clean) || len(clean) >= 2 && clean[:2] == ".."+string(os.PathSeparator) {
		return "", ErrOutside
	}
	normalized := filepath.ToSlash(clean)
	if s.Policy.Denied(normalized) {
		return "", ErrOutside
	}
	parts := strings.Split(clean, string(os.PathSeparator))
	if strings.EqualFold(parts[0], ".mcp-trash") {
		return "", ErrOutside
	}
	for i, part := range parts {
		cur := filepath.Join(s.Root, filepath.Join(parts[:i+1]...))
		info, e := os.Lstat(cur)
		if errors.Is(e, fs.ErrNotExist) {
			break
		}
		if e != nil {
			return "", e
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", ErrOutside
		}
		if i < len(parts)-1 && !info.IsDir() {
			return "", fmt.Errorf("%s is not a directory", part)
		}
	}
	return filepath.Join(s.Root, clean), nil
}
