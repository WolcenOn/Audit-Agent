package state

import (
	"audit-agent/internal/collectors/packages"
	"testing"
)

func TestDiffPackagesUpdated(t *testing.T) {
	p := []packages.Package{{Name: "x", Version: "1"}}
	c := []packages.Package{{Name: "x", Version: "2"}}
	d := DiffPackages(p, c)
	if len(d) != 1 || d[0].Type != PackageUpdated {
		t.Fatalf("got %#v", d)
	}
}
