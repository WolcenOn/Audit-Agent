package state

import (
	"audit-agent/internal/collectors/ports"
	"testing"
)

func TestDiffPortsOpenAndClose(t *testing.T) {
	prev := []ports.Port{{Protocol: "tcp", Address: "0.0.0.0", Port: 22}}
	curr := []ports.Port{{Protocol: "tcp", Address: "0.0.0.0", Port: 8080}}
	got := DiffPorts(prev, curr)
	if len(got) != 2 {
		t.Fatalf("expected 2 changes, got %d", len(got))
	}
	foundOpen, foundClose := false, false
	for _, c := range got {
		if c.Type == PortOpened && c.Current != nil && c.Current.Port == 8080 {
			foundOpen = true
		}
		if c.Type == PortClosed && c.Previous != nil && c.Previous.Port == 22 {
			foundClose = true
		}
	}
	if !foundOpen || !foundClose {
		t.Fatalf("missing expected changes: %#v", got)
	}
}
