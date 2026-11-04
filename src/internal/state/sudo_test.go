package state

import (
	"audit-agent/internal/collectors/groups"
	"testing"
)

func TestDiffSudoGranted(t *testing.T) {
	prev := []groups.Group{{Name: "sudo", Members: []string{"ubuntu"}}}
	curr := []groups.Group{{Name: "sudo", Members: []string{"ubuntu", "demo-user"}}}
	got := DiffSudo(prev, curr)
	if len(got) != 1 || got[0].Type != SudoGranted || got[0].User != "demo-user" {
		t.Fatalf("unexpected changes: %#v", got)
	}
}

func TestDiffSudoRemoved(t *testing.T) {
	prev := []groups.Group{{Name: "sudo", Members: []string{"ubuntu", "demo-user"}}}
	curr := []groups.Group{{Name: "sudo", Members: []string{"ubuntu"}}}
	got := DiffSudo(prev, curr)
	if len(got) != 1 || got[0].Type != SudoRemoved || got[0].User != "demo-user" {
		t.Fatalf("unexpected changes: %#v", got)
	}
}
