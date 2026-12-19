package main

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestSessionLimitCountsConcurrentAdmissions(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusAccepted)
	})
	h := sessionLimit(next, mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, nil), 1)
	firstDone := make(chan int, 1)
	go func() {
		r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		firstDone <- w.Code
	}()
	<-entered
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/mcp", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("second admission status = %d, want %d", w.Code, http.StatusServiceUnavailable)
	}
	close(release)
	if code := <-firstDone; code != http.StatusAccepted {
		t.Fatalf("first admission status = %d, want %d", code, http.StatusAccepted)
	}
}

func TestSessionLimitConcurrentRequestsAreRaceSafe(t *testing.T) {
	h := sessionLimit(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, nil), 10)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp", nil))
		}()
	}
	wg.Wait()
}
