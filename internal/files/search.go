package files

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const maxSearchFileBytes int64 = 1 << 20

type Stat struct {
	Path          string    `json:"path"`
	Size          int64     `json:"size"`
	Mode          string    `json:"mode"`
	ModTime       time.Time `json:"modtime"`
	SHA256        string    `json:"sha256,omitempty"`
	HashTruncated bool      `json:"hash_truncated,omitempty"`
}
type SearchMatch struct {
	Path    string `json:"path"`
	Line    int    `json:"line,omitempty"`
	Match   string `json:"match,omitempty"`
	Context string `json:"context,omitempty"`
}
type SearchResult struct {
	Results   []SearchMatch `json:"results"`
	Truncated bool          `json:"truncated"`
	Scanned   int           `json:"scanned"`
}

func ioCopyContext(ctx context.Context, dst io.Writer, src io.Reader, limit int64) (int64, error) {
	buf := make([]byte, 32*1024)
	var n int64
	for n < limit {
		select {
		case <-ctx.Done():
			return n, ctx.Err()
		default:
		}
		want := int64(len(buf))
		if limit-n < want {
			want = limit - n
		}
		nr, er := src.Read(buf[:want])
		if nr > 0 {
			nw, ew := dst.Write(buf[:nr])
			n += int64(nw)
			if ew != nil {
				return n, ew
			}
			if nw != nr {
				return n, io.ErrShortWrite
			}
		}
		if er == io.EOF {
			break
		}
		if er != nil {
			return n, er
		}
		if nr == 0 {
			return n, io.ErrNoProgress
		}
	}
	return n, nil
}
func ioReadContext(ctx context.Context, f io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = 10 << 20
	}
	b := make([]byte, 0)
	buf := make([]byte, 32*1024)
	for int64(len(b)) <= limit {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		n, e := f.Read(buf)
		if n > 0 {
			if int64(len(b))+int64(n) > limit {
				return nil, errors.New("file exceeds search read limit")
			}
			b = append(b, buf[:n]...)
		}
		if e == io.EOF {
			return b, nil
		}
		if e != nil {
			return nil, e
		}
		if n == 0 {
			return nil, io.ErrNoProgress
		}
	}
	return b, nil
}

func (s Store) StatContext(ctx context.Context, name string, hash bool) (Stat, error) {
	if err := s.acquire(ctx); err != nil {
		return Stat{}, err
	}
	defer s.release()
	p, e := s.Resolve(name, false)
	if e != nil {
		return Stat{}, e
	}
	f, e := os.Open(p)
	if e != nil {
		return Stat{}, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return Stat{}, e
	}
	if !st.Mode().IsRegular() {
		return Stat{}, errors.New("path is not a regular file")
	}
	out := Stat{Path: name, Size: st.Size(), Mode: st.Mode().String(), ModTime: st.ModTime().UTC()}
	if hash {
		limit := s.MaxBytes
		if limit <= 0 {
			limit = 10 << 20
		}
		h := sha256.New()
		n, e := ioCopyContext(ctx, h, f, limit)
		if e != nil {
			return Stat{}, e
		}
		out.SHA256 = hex.EncodeToString(h.Sum(nil))
		out.HashTruncated = n < st.Size()
	}
	return out, nil
}
func (s Store) SearchFilesContext(ctx context.Context, root, pattern string, maxResults int) (SearchResult, error) {
	if pattern == "" {
		return SearchResult{}, errors.New("pattern is required")
	}
	if _, e := filepath.Match(pattern, "probe"); e != nil {
		return SearchResult{}, errors.New("invalid glob pattern")
	}
	if maxResults < 1 || maxResults > s.MaxEntries {
		return SearchResult{}, fmt.Errorf("limit must be between 1 and %d", s.MaxEntries)
	}
	base := s.Root
	if root != "" && root != "." {
		var e error
		base, e = s.Resolve(root, false)
		if e != nil {
			return SearchResult{}, e
		}
	}
	st, e := os.Stat(base)
	if e != nil {
		return SearchResult{}, e
	}
	if !st.IsDir() {
		return SearchResult{}, errors.New("path is not a directory")
	}
	out := SearchResult{Results: []SearchMatch{}}
	work := 0
	e = filepath.WalkDir(base, func(p string, d fs.DirEntry, walkErr error) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		work++
		if work > s.MaxWork {
			return errors.New("search work limit exceeded")
		}
		if walkErr != nil {
			return walkErr
		}
		rel, _ := filepath.Rel(s.Root, p)
		if rel != "." && s.Policy.ExplicitlyDenied(filepath.ToSlash(rel)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		depthRel, _ := filepath.Rel(base, p)
		depth := 0
		if depthRel != "." {
			depth = len(strings.Split(depthRel, string(os.PathSeparator)))
		}
		if depth > s.MaxDepth {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if p == filepath.Join(s.Root, ".mcp-trash") {
			return filepath.SkipDir
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if s.Policy.Denied(filepath.ToSlash(rel)) {
			return nil
		}
		if ok, _ := filepath.Match(pattern, d.Name()); !ok {
			if ok, _ = filepath.Match(pattern, filepath.ToSlash(rel)); !ok {
				return nil
			}
		}
		if len(out.Results) >= maxResults {
			out.Truncated = true
			return fs.SkipAll
		}
		out.Results = append(out.Results, SearchMatch{Path: filepath.ToSlash(rel)})
		return nil
	})
	if e != nil {
		return out, e
	}
	sort.Slice(out.Results, func(i, j int) bool { return out.Results[i].Path < out.Results[j].Path })
	return out, nil
}
func (s Store) SearchContentContext(ctx context.Context, root, query string, maxResults, contextBytes int) (SearchResult, error) {
	if query == "" {
		return SearchResult{}, errors.New("query is required")
	}
	if maxResults < 1 || maxResults > s.MaxEntries {
		return SearchResult{}, fmt.Errorf("limit must be between 1 and %d", s.MaxEntries)
	}
	if contextBytes < 0 || contextBytes > 512 {
		return SearchResult{}, errors.New("context_bytes must be between 0 and 512")
	}
	base := s.Root
	if root != "" && root != "." {
		var e error
		base, e = s.Resolve(root, false)
		if e != nil {
			return SearchResult{}, e
		}
	}
	st, e := os.Stat(base)
	if e != nil {
		return SearchResult{}, e
	}
	if !st.IsDir() {
		return SearchResult{}, errors.New("path is not a directory")
	}
	out := SearchResult{Results: []SearchMatch{}}
	work := 0
	e = filepath.WalkDir(base, func(p string, d fs.DirEntry, we error) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		work++
		if work > s.MaxWork {
			return errors.New("search work limit exceeded")
		}
		if we != nil {
			return we
		}
		rel, _ := filepath.Rel(base, p)
		absRel, _ := filepath.Rel(s.Root, p)
		if absRel != "." && s.Policy.ExplicitlyDenied(filepath.ToSlash(absRel)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		dep := 0
		if rel != "." {
			dep = len(strings.Split(rel, string(os.PathSeparator)))
		}
		if dep > s.MaxDepth {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if p == filepath.Join(s.Root, ".mcp-trash") {
			return filepath.SkipDir
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if s.Policy.Denied(filepath.ToSlash(absRel)) {
			return nil
		}
		if out.Scanned >= s.MaxEntries {
			out.Truncated = true
			return fs.SkipAll
		}
		out.Scanned++
		resolved, e := s.Resolve(filepath.ToSlash(absRel), false)
		if e != nil {
			return e
		}
		f, e := os.Open(resolved)
		if e != nil {
			return e
		}
		readLimit := s.MaxBytes
		if readLimit <= 0 || readLimit > maxSearchFileBytes {
			readLimit = maxSearchFileBytes
		}
		data, e := ioReadContext(ctx, f, readLimit)
		closeErr := f.Close()
		if e != nil {
			if e.Error() == "file exceeds search read limit" {
				out.Truncated = true
				return nil
			}
			return e
		}
		if closeErr != nil {
			return closeErr
		}
		if !utf8.Valid(data) {
			return nil
		}
		for lineNo, line := range strings.Split(string(data), "\n") {
			idx := strings.Index(line, query)
			if idx >= 0 {
				if len(out.Results) >= maxResults {
					out.Truncated = true
					return fs.SkipAll
				}
				lo := idx - contextBytes
				if lo < 0 {
					lo = 0
				}
				hi := idx + len(query) + contextBytes
				if hi > len(line) {
					hi = len(line)
				}
				out.Results = append(out.Results, SearchMatch{Path: filepath.ToSlash(absRel), Line: lineNo + 1, Match: line[idx : idx+len(query)], Context: line[lo:hi]})
			}
		}
		return nil
	})
	return out, e
}
