package state

import "audit-agent/internal/collectors/packages"

type PackageChangeType string

const (
	PackageInstalled PackageChangeType = "PACKAGE_INSTALLED"
	PackageRemoved   PackageChangeType = "PACKAGE_REMOVED"
	PackageUpdated   PackageChangeType = "PACKAGE_UPDATED"
)

type PackageChange struct {
	Type     PackageChangeType
	Previous *packages.Package
	Current  *packages.Package
}

func DiffPackages(previous, current []packages.Package) []PackageChange {
	p := map[string]packages.Package{}
	c := map[string]packages.Package{}
	for _, x := range previous {
		p[x.Name] = x
	}
	for _, x := range current {
		c[x.Name] = x
	}
	var out []PackageChange
	for n, x := range c {
		y, ok := p[n]
		if !ok {
			xx := x
			out = append(out, PackageChange{Type: PackageInstalled, Current: &xx})
		} else if y.Version != x.Version {
			yy, xx := y, x
			out = append(out, PackageChange{Type: PackageUpdated, Previous: &yy, Current: &xx})
		}
	}
	for n, x := range p {
		if _, ok := c[n]; !ok {
			xx := x
			out = append(out, PackageChange{Type: PackageRemoved, Previous: &xx})
		}
	}
	return out
}
