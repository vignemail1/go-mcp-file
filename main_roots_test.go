package main

import (
	"testing"

	"github.com/vignemail1/go-mcp-file/internal/files"
)

func TestSelectResourceRoot(t *testing.T) {
	stores := map[string]files.Store{"docs": {}, "archive": {}}
	for _, tc := range []struct{ input, wantURI, wantRoot string }{
		{"mcp-file:///report.txt", "mcp-file:///report.txt", "archive"},
		{"mcp-file:///@docs/report%20one.txt", "mcp-file:///report%20one.txt", "docs"},
	} {
		uri, root, err := selectResourceRoot(tc.input, "archive", stores)
		if err != nil || uri != tc.wantURI || root != tc.wantRoot {
			t.Errorf("selectResourceRoot(%q) = %q, %q, %v", tc.input, uri, root, err)
		}
	}
	for _, input := range []string{"mcp-file:///@missing/a.txt", "mcp-file:///@docs", "mcp-file:///@docs/../secret"} {
		if _, _, err := selectResourceRoot(input, "archive", stores); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}

func TestCrossRootTransferDenied(t *testing.T) {
	if err := validateDestinationRoot("docs", "archive"); err == nil {
		t.Fatal("cross-root transfer accepted")
	}
	if err := validateDestinationRoot("docs", "docs"); err != nil {
		t.Fatalf("same-root transfer rejected: %v", err)
	}
	if err := validateDestinationRoot("docs", ""); err != nil {
		t.Fatalf("implicit same-root transfer rejected: %v", err)
	}
}
