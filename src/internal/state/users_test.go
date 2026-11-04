package state

import (
	"testing"

	"audit-agent/internal/collectors/users"
)

func TestDiffUsersCreated(t *testing.T) {
	prev := []users.User{{Name: "root", UID: 0, GID: 0, Home: "/root", Shell: "/bin/bash"}}
	curr := append(prev, users.User{Name: "demo", UID: 1001, GID: 1001, Home: "/home/demo", Shell: "/bin/bash"})

	changes := DiffUsers(prev, curr)
	if len(changes) != 1 {
		t.Fatalf("expected 1 change, got %d", len(changes))
	}
	if changes[0].Type != UserCreated || changes[0].Current == nil || changes[0].Current.Name != "demo" {
		t.Fatalf("unexpected change: %#v", changes[0])
	}
}

func TestDiffUsersUIDAndShell(t *testing.T) {
	prev := []users.User{{Name: "demo", UID: 1001, GID: 1001, Home: "/home/demo", Shell: "/bin/bash"}}
	curr := []users.User{{Name: "demo", UID: 2001, GID: 1001, Home: "/home/demo", Shell: "/usr/sbin/nologin"}}

	changes := DiffUsers(prev, curr)
	if len(changes) != 2 {
		t.Fatalf("expected 2 changes, got %d", len(changes))
	}
}
