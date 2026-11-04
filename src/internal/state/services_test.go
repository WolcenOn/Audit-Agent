package state

import (
	"audit-agent/internal/collectors/services"
	"testing"
)

func TestDiffServicesStartStop(t *testing.T) {
	p := []services.Service{{Name: "x.service", ActiveState: "inactive"}}
	c := []services.Service{{Name: "x.service", ActiveState: "active"}}
	d := DiffServices(p, c)
	if len(d) != 1 || d[0].Type != ServiceStarted {
		t.Fatalf("got %#v", d)
	}
}
