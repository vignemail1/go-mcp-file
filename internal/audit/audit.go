package audit

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Event struct {
	Timestamp     string `json:"timestamp"`
	Operation     string `json:"operation"`
	RequestID     any    `json:"request_id,omitempty"`
	ClientAddress string `json:"client_address,omitempty"`
	Caller        string `json:"caller,omitempty"`
	Path          string `json:"path,omitempty"`
	Outcome       string `json:"outcome"`
	ErrorCode     string `json:"error_code,omitempty"`
	Bytes         int64  `json:"bytes,omitempty"`
}
type Logger struct {
	mu     sync.Mutex
	out    io.Writer
	key    []byte
	closer io.Closer
}

func Open(path string) (*Logger, error) {
	l := &Logger{out: os.Stderr, key: make([]byte, 32)}
	if _, err := rand.Read(l.key); err != nil {
		return nil, err
	}
	if path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		if err = f.Chmod(0600); err != nil {
			f.Close()
			return nil, err
		}
		l.out = f
		l.closer = f
	}
	return l, nil
}
func (l *Logger) Close() error {
	if l.closer != nil {
		return l.closer.Close()
	}
	return nil
}
func (l *Logger) Fingerprint(token string) string {
	if token == "" {
		return ""
	}
	m := hmac.New(sha256.New, l.key)
	m.Write([]byte(token))
	return hex.EncodeToString(m.Sum(nil)[:16])
}
func (l *Logger) Record(e Event) {
	e.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	if e.Outcome != "success" {
		e.Outcome = "denied"
		if e.ErrorCode == "" {
			e.ErrorCode = "operation_failed"
		}
	}
	if e.Path != "" {
		e.Path = SafePath(e.Path)
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.out.Write(append(b, '\n'))
}
func SafePath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if strings.HasPrefix(p, "/") || (len(p) >= 2 && p[1] == ':') || filepath.IsAbs(filepath.FromSlash(p)) {
		return "[invalid]"
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(p)))
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return clean
	}
	return clean
}
func Address(hostport string) string {
	host, _, err := net.SplitHostPort(hostport)
	if err == nil {
		return host
	}
	if net.ParseIP(hostport) != nil {
		return hostport
	}
	return ""
}
