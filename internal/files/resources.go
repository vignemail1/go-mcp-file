package files

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const ResourceScheme = "mcp-file"

// ResourceURI encodes a relative slash-path as mcp-file:///path, escaping each component.
func ResourceURI(name string) (string, error) {
	if _, err := cleanResourcePath(name); err != nil {
		return "", err
	}
	parts := strings.Split(name, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return ResourceScheme + ":///" + strings.Join(parts, "/"), nil
}

// ParseResourceURI accepts only local mcp-file URIs with a relative slash path.
func ParseResourceURI(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != ResourceScheme || u.Host != "" || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || !strings.HasPrefix(u.EscapedPath(), "/") {
		return "", ErrOutside
	}
	p := strings.TrimPrefix(u.EscapedPath(), "/")
	parts := strings.Split(p, "/")
	for i, part := range parts {
		decoded, e := url.PathUnescape(part)
		if e != nil {
			return "", ErrOutside
		}
		if decoded == "" || strings.Contains(decoded, "/") || strings.Contains(decoded, "\\") {
			return "", ErrOutside
		}
		parts[i] = decoded
	}
	return cleanResourcePath(strings.Join(parts, "/"))
}

func cleanResourcePath(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, "\\\x00") || strings.HasPrefix(name, "/") {
		return "", ErrOutside
	}
	for _, p := range strings.Split(name, "/") {
		if p == "" || p == "." || p == ".." {
			return "", ErrOutside
		}
	}
	return name, nil
}

// ReadResourceContext reads a bounded regular file without following symlinks.
func (s Store) ReadResourceContext(ctx context.Context, uri string) (data []byte, contentType string, binary bool, err error) {
	name, err := ParseResourceURI(uri)
	if err != nil {
		return nil, "", false, ErrOutside
	}
	if err = s.acquire(ctx); err != nil {
		return nil, "", false, errors.New("resource read failed")
	}
	defer s.release()
	p, e := s.Resolve(name, false)
	if e != nil {
		return nil, "", false, errors.New("resource not found")
	}
	f, e := os.Open(p)
	if e != nil {
		return nil, "", false, errors.New("resource not found")
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > s.MaxBytes {
		return nil, "", false, errors.New("resource unavailable")
	}
	data, e = io.ReadAll(io.LimitReader(f, s.MaxBytes+1))
	if e != nil || int64(len(data)) > s.MaxBytes {
		return nil, "", false, errors.New("resource unavailable")
	}
	contentType = mime.TypeByExtension(filepath.Ext(name))
	if contentType == "" {
		contentType = http.DetectContentType(data)
	}
	binary = !utf8.Valid(data)
	if binary && contentType == "application/octet-stream" {
		contentType = "application/octet-stream"
	}
	return data, contentType, binary, nil
}
