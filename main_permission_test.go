package main

import (
	"strings"
	"testing"
)

func TestRequirePermission(t *testing.T) {
	for _, op := range []string{"read", "list", "write", "delete"} {
		err := requirePermission(false, op)
		if err == nil || err.Error() != "PERMISSION_DENIED: "+op+" operation is disabled by configuration" {
			t.Errorf("%s error=%v", op, err)
		}
		if err := requirePermission(true, op); err != nil {
			t.Errorf("enabled %s denied: %v", op, err)
		}
	}
	if !strings.Contains(PermissionError{Operation: "read"}.Error(), "PERMISSION_DENIED") {
		t.Fatal("unstable permission error")
	}
}

func TestResourcePermissionUsesReadPolicy(t *testing.T) {
	if err := requirePermission(false, "read"); err == nil {
		t.Fatal("resource read permission was not denied")
	}
}
