package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetricsEndpointAndAggregateCounters(t *testing.T) {
	m := &requestMetrics{}
	wrapped := m.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	wrapped.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/secret/path?token=hidden", nil))

	rr := httptest.NewRecorder()
	m.handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("unexpected metrics response: %d %q", rr.Code, rr.Header().Get("Content-Type"))
	}
	body := rr.Body.String()
	for _, want := range []string{"go_mcp_file_http_requests_total 1", "go_mcp_file_http_errors_total 1", "go_mcp_file_http_duration_seconds_sum"} {
		if !strings.Contains(body, want) { t.Errorf("metrics lack %q: %s", want, body) }
	}
	for _, forbidden := range []string{"secret", "hidden", "path", "token"} {
		if strings.Contains(body, forbidden) { t.Errorf("metrics exposed %q", forbidden) }
	}
}

func TestMetricsEndpointRejectsOtherRoutesAndMethods(t *testing.T) {
	m := &requestMetrics{}
	for _, tc := range []struct{ method, path string; status int }{
		{http.MethodGet, "/", http.StatusNotFound},
		{http.MethodPost, "/metrics", http.StatusMethodNotAllowed},
	} {
		rr := httptest.NewRecorder()
		m.handler().ServeHTTP(rr, httptest.NewRequest(tc.method, tc.path, nil))
		if rr.Code != tc.status { t.Errorf("%s %s: got %d want %d", tc.method, tc.path, rr.Code, tc.status) }
	}
}
