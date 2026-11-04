package state

import (
	"audit-agent/internal/collectors/files"
	"testing"
)

func TestDiffFilesHashAndPermission(t *testing.T) {
	prev := []files.FileState{{Path: "/etc/example", Exists: true, Mode: 0644, UID: 0, GID: 0, SHA256: "a", HashAvailable: true}}
	curr := []files.FileState{{Path: "/etc/example", Exists: true, Mode: 0600, UID: 0, GID: 0, SHA256: "b", HashAvailable: true}}
	got := DiffFiles(prev, curr)
	if len(got) != 2 {
		t.Fatalf("expected 2 changes, got %d: %#v", len(got), got)
	}
}
