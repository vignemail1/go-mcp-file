package limits

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type Limiter struct {
	mu      sync.Mutex
	clients map[string]*bucket
	rate    float64
	burst   float64
	trusted []*net.IPNet
}
type bucket struct {
	tokens float64
	at     time.Time
}

func New(rate, burst int, cidrs []string) *Limiter {
	l := &Limiter{clients: map[string]*bucket{}, rate: float64(rate) / 60, burst: float64(burst)}
	for _, s := range cidrs {
		_, n, e := net.ParseCIDR(s)
		if e == nil {
			l.trusted = append(l.trusted, n)
		}
	}
	return l
}
func (l *Limiter) client(r *http.Request) string {
	host, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	trusted := false
	for _, n := range l.trusted {
		if ip != nil && n.Contains(ip) {
			trusted = true
			break
		}
	}
	if trusted {
		if f := r.Header.Get("X-Forwarded-For"); f != "" {
			first := f
			for i, c := range f {
				if c == ',' {
					first = f[:i]
					break
				}
			}
			if parsed := net.ParseIP(strings.TrimSpace(first)); parsed != nil {
				return parsed.String()
			}
		}
	}
	return host
}
func (l *Limiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.clients[key]
	if b == nil {
		b = &bucket{tokens: l.burst, at: now}
		l.clients[key] = b
	}
	b.tokens += now.Sub(b.at).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
func (l *Limiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := l.client(r)
		if !l.Allow(key, time.Now()) {
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
