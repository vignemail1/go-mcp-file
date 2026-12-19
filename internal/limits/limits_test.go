package limits

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestLimiterBurst(t *testing.T) {
	l := New(1, 2, nil)
	now := time.Now()
	if !l.Allow("x", now) || !l.Allow("x", now) || l.Allow("x", now) {
		t.Fatal("burst not enforced")
	}
}
func TestForwardedAddressIgnoredWithoutTrustedProxy(t *testing.T) {
	l := New(10, 2, nil)
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("X-Forwarded-For", "198.51.100.8")
	if got := l.client(r); got != "192.0.2.1" {
		t.Fatalf("got %q", got)
	}
}
