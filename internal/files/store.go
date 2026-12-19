package files

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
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
	Policy         Policy
	slotOnce       *sync.Once
}
type Entry struct {
	Path      string    `json:"path"`
	Directory bool      `json:"directory"`
	Size      int64     `json:"size"`
	ModTime   time.Time `json:"modtime,omitempty"`
}
type FileMetadata struct {
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	ModTime   time.Time `json:"modtime"`
	SHA256    string    `json:"sha256"`
	Offset    int64     `json:"offset"`
	Bytes     int       `json:"bytes"`
	Truncated bool      `json:"truncated"`
	Content   string    `json:"content,omitempty"`
}
type ListPage struct {
	Entries    []Entry `json:"entries"`
	NextCursor string  `json:"next_cursor,omitempty"`
}
type listCursor struct {
	Offset    int    `json:"o"`
	Path      string `json:"p"`
	Recursive bool   `json:"r"`
}

var cursorKey = func() []byte {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return b
}()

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
	if s.Policy.Denied(filepath.ToSlash(clean)) {
		return "", ErrOutside
	}
	if strings.EqualFold(parts[0], ".mcp-trash") {
		return "", ErrOutside
	}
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
		if s.Policy.ExplicitlyDenied(name) {
			return nil, ErrOutside
		}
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
		if filepath.Clean(p) == filepath.Join(s.Root, ".mcp-trash") {
			return filepath.SkipDir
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
		if rel != "." && s.Policy.ExplicitlyDenied(filepath.ToSlash(rel)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if rel != "." && !s.Policy.Denied(filepath.ToSlash(rel)) {
			if len(entries) >= s.MaxEntries {
				return io.EOF
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			entries = append(entries, Entry{Path: filepath.ToSlash(rel), Directory: d.IsDir(), Size: info.Size(), ModTime: info.ModTime()})
		}
		if !recursive && p != root && d.IsDir() {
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

// ReadRangeContext returns a bounded byte range and full-file metadata. Binary bytes are represented in base64.
func (s Store) ReadRangeContext(ctx context.Context, name string, offset, length int64, metadataOnly bool, encoding string) (FileMetadata, error) {
	if err := s.acquire(ctx); err != nil {
		return FileMetadata{}, err
	}
	defer s.release()
	if offset < 0 || length < 0 {
		return FileMetadata{}, errors.New("offset and length must be non-negative")
	}
	p, err := s.Resolve(name, false)
	if err != nil {
		return FileMetadata{}, err
	}
	f, err := os.Open(p)
	if err != nil {
		return FileMetadata{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return FileMetadata{}, err
	}
	if !st.Mode().IsRegular() {
		return FileMetadata{}, errors.New("path is not a regular file")
	}
	if s.MaxBytes > 0 && st.Size() > s.MaxBytes {
		return FileMetadata{}, fmt.Errorf("file exceeds %d bytes", s.MaxBytes)
	}
	h := sha256.New()
	if _, err = io.Copy(h, io.LimitReader(f, s.MaxBytes+1)); err != nil {
		return FileMetadata{}, err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return FileMetadata{}, err
	}
	m := FileMetadata{Path: name, Size: st.Size(), ModTime: st.ModTime().UTC(), SHA256: hex.EncodeToString(h.Sum(nil)), Offset: offset}
	if metadataOnly || offset >= st.Size() {
		m.Truncated = offset < st.Size()
		return m, nil
	}
	if length == 0 {
		length = s.MaxBytes
	}
	if s.MaxBytes > 0 && length > s.MaxBytes {
		length = s.MaxBytes
	}
	if length > st.Size()-offset {
		length = st.Size() - offset
	}
	if _, err = f.Seek(offset, io.SeekStart); err != nil {
		return FileMetadata{}, err
	}
	b, err := io.ReadAll(io.LimitReader(f, length))
	if err != nil {
		return FileMetadata{}, err
	}
	if encoding == "base64" {
		m.Content = base64.StdEncoding.EncodeToString(b)
	} else if encoding == "" || encoding == "utf8" {
		if !utf8.Valid(b) {
			return FileMetadata{}, errors.New("binary content requires encoding=base64")
		}
		m.Content = string(b)
	} else {
		return FileMetadata{}, errors.New("encoding must be utf8 or base64")
	}
	m.Bytes = len(b)
	m.Truncated = offset+int64(len(b)) < st.Size()
	return m, nil
}

func (s Store) ListPageContext(ctx context.Context, name string, recursive bool, limit int, cursor string) (ListPage, error) {
	if limit < 1 || limit > s.MaxEntries {
		return ListPage{}, fmt.Errorf("limit must be between 1 and %d", s.MaxEntries)
	}
	offset := 0
	if cursor != "" {
		c, e := decodeCursor(cursor)
		if e != nil {
			return ListPage{}, e
		}
		normalized := strings.Trim(filepath.ToSlash(filepath.Clean(strings.ReplaceAll(name, "\\", "/"))), ".")
		if normalized == "" {
			normalized = "."
		}
		if c.Path != normalized || c.Recursive != recursive {
			return ListPage{}, errors.New("cursor does not match listing path or options")
		}
		offset = c.Offset
	}
	entries, err := s.ListContext(ctx, name, recursive)
	if err != nil {
		return ListPage{}, err
	}
	if offset > len(entries) {
		return ListPage{}, errors.New("invalid cursor offset")
	}
	end := offset + limit
	if end > len(entries) {
		end = len(entries)
	}
	page := ListPage{Entries: entries[offset:end]}
	if end < len(entries) {
		norm := strings.Trim(filepath.ToSlash(filepath.Clean(strings.ReplaceAll(name, "\\", "/"))), ".")
		if norm == "" {
			norm = "."
		}
		page.NextCursor = encodeCursor(listCursor{Offset: end, Path: norm, Recursive: recursive})
	}
	return page, nil
}
func encodeCursor(c listCursor) string {
	b, _ := json.Marshal(c)
	mac := hmac.New(sha256.New, cursorKey)
	mac.Write(b)
	return base64.RawURLEncoding.EncodeToString(append(b, mac.Sum(nil)...))
}
func decodeCursor(v string) (listCursor, error) {
	var c listCursor
	b, e := base64.RawURLEncoding.DecodeString(v)
	if e != nil || len(b) <= sha256.Size {
		return c, errors.New("invalid cursor")
	}
	raw, sig := b[:len(b)-sha256.Size], b[len(b)-sha256.Size:]
	mac := hmac.New(sha256.New, cursorKey)
	mac.Write(raw)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return c, errors.New("invalid cursor")
	}
	if json.Unmarshal(raw, &c) != nil || c.Offset < 0 {
		return c, errors.New("invalid cursor")
	}
	return c, nil
}

func (s Store) Write(name, content, encoding string, overwrite, createParents bool) error {
	return s.WriteConditionalContext(context.Background(), name, content, encoding, overwrite, createParents, "")
}
func (s Store) WriteContext(ctx context.Context, name, content, encoding string, overwrite, createParents bool) error {
	return s.WriteConditionalContext(ctx, name, content, encoding, overwrite, createParents, "")
}

// WriteConditionalContext atomically writes, optionally requiring the current file's SHA-256 to match expectedSHA256.
func (s Store) WriteConditionalContext(ctx context.Context, name, content, encoding string, overwrite, createParents bool, expectedSHA256 string) error {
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
	if expectedSHA256 != "" {
		if !overwrite || len(expectedSHA256) != sha256.Size*2 {
			return errors.New("expected_sha256 requires overwrite=true and a 64-character SHA-256")
		}
		if _, err := hex.DecodeString(expectedSHA256); err != nil {
			return errors.New("expected_sha256 must be hexadecimal")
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
		if expectedSHA256 != "" {
			current, e := os.ReadFile(p)
			if e != nil {
				return e
			}
			sum := sha256.Sum256(current)
			if !strings.EqualFold(hex.EncodeToString(sum[:]), expectedSHA256) {
				return errors.New("expected_sha256 does not match current file")
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	} else if expectedSHA256 != "" {
		return errors.New("expected_sha256 requires an existing file")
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

type trashMetadata struct {
	ID           string    `json:"id"`
	OriginalPath string    `json:"original_path"`
	SHA256       string    `json:"sha256"`
	Size         int64     `json:"size"`
	DeletedAt    time.Time `json:"deleted_at"`
}

// Delete moves a regular file into the private, root-confined trash and never unlinks it.
func (s Store) Delete(name string) error {
	_, err := s.TrashContext(context.Background(), name)
	return err
}

func (s Store) DeleteContext(ctx context.Context, name string) error {
	_, err := s.TrashContext(ctx, name)
	return err
}

// TrashContext returns an opaque identifier that can later be passed to RestoreContext.
func (s Store) TrashContext(ctx context.Context, name string) (string, error) {
	if err := s.acquire(ctx); err != nil {
		return "", err
	}
	defer s.release()
	p, err := s.Resolve(name, false)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("only regular files can be deleted")
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	if s.MaxBytes > 0 && int64(len(data)) > s.MaxBytes {
		return "", fmt.Errorf("file exceeds %d bytes", s.MaxBytes)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	trash := filepath.Join(s.Root, ".mcp-trash")
	if err := os.Mkdir(trash, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	trashInfo, err := os.Lstat(trash)
	if err != nil || !trashInfo.IsDir() || trashInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("unsafe trash directory")
	}
	if err := os.Chmod(trash, 0700); err != nil {
		return "", err
	}
	id, err := newTrashID()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	relPath, err := filepath.Rel(s.Root, p)
	if err != nil {
		return "", err
	}
	meta := trashMetadata{ID: id, OriginalPath: filepath.ToSlash(relPath), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data)), DeletedAt: time.Now().UTC()}
	metaData, err := json.Marshal(meta)
	if err != nil {
		return "", err
	}
	payload := filepath.Join(trash, id+".data")
	if err := writePrivateFile(payload, data); err != nil {
		return "", err
	}
	if err := writePrivateFile(filepath.Join(trash, id+".json"), metaData); err != nil {
		_ = os.Remove(payload)
		return "", err
	}
	if err := os.Remove(p); err != nil {
		_ = os.Remove(payload)
		_ = os.Remove(filepath.Join(trash, id+".json"))
		return "", err
	}
	return id, nil
}

// RestoreContext validates private metadata and restores only when the original name is free.
func (s Store) RestoreContext(ctx context.Context, id string) (string, error) {
	if err := s.acquire(ctx); err != nil {
		return "", err
	}
	defer s.release()
	if len(id) != 32 {
		return "", errors.New("invalid trash ID")
	}
	if _, err := hex.DecodeString(id); err != nil {
		return "", errors.New("invalid trash ID")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	trash := filepath.Join(s.Root, ".mcp-trash")
	trashInfo, err := os.Lstat(trash)
	if err != nil || !trashInfo.IsDir() || trashInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("unsafe trash directory")
	}
	metaPath, payload := filepath.Join(trash, id+".json"), filepath.Join(trash, id+".data")
	metaInfo, err := os.Lstat(metaPath)
	if err != nil {
		return "", err
	}
	if !metaInfo.Mode().IsRegular() || !privateFileMode(metaInfo.Mode()) {
		return "", errors.New("unsafe trash metadata permissions")
	}
	b, err := os.ReadFile(metaPath)
	if err != nil {
		return "", err
	}
	var meta trashMetadata
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&meta); err != nil {
		return "", errors.New("invalid trash metadata")
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return "", errors.New("invalid trash metadata")
	}
	if meta.ID != id || meta.Size < 0 || len(meta.SHA256) != 64 || meta.DeletedAt.IsZero() || filepath.ToSlash(meta.OriginalPath) != meta.OriginalPath {
		return "", errors.New("invalid trash metadata")
	}
	if _, err := hex.DecodeString(meta.SHA256); err != nil {
		return "", errors.New("invalid trash metadata")
	}
	dest, err := s.Resolve(meta.OriginalPath, true)
	if err != nil {
		return "", fmt.Errorf("invalid original path in trash metadata: %w", err)
	}
	pi, err := os.Lstat(payload)
	if err != nil {
		return "", err
	}
	if !pi.Mode().IsRegular() || !privateFileMode(pi.Mode()) {
		return "", errors.New("unsafe trash payload")
	}
	f, err := os.Open(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.New()
	n, copyErr := io.Copy(sum, io.LimitReader(f, s.MaxBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if n != meta.Size || hex.EncodeToString(sum.Sum(nil)) != meta.SHA256 || (s.MaxBytes > 0 && n > s.MaxBytes) {
		return "", errors.New("trash payload integrity check failed")
	}
	parent, err := os.Lstat(filepath.Dir(dest))
	if err != nil {
		return "", err
	}
	if !parent.IsDir() {
		return "", errors.New("restore parent is not a directory")
	}
	// Hard-linking ensures restore never replaces an existing destination.
	if err := os.Link(payload, dest); err != nil {
		return "", err
	}
	if err := os.Remove(payload); err != nil {
		_ = os.Remove(dest)
		return "", err
	}
	if err := os.Remove(metaPath); err != nil {
		return "", err
	}
	return meta.OriginalPath, nil
}

func newTrashID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func writePrivateFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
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
