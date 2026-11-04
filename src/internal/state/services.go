package state

import "audit-agent/internal/collectors/services"

type ServiceChangeType string

const (
	ServiceStarted  ServiceChangeType = "SERVICE_STARTED"
	ServiceStopped  ServiceChangeType = "SERVICE_STOPPED"
	ServiceEnabled  ServiceChangeType = "SERVICE_ENABLED"
	ServiceDisabled ServiceChangeType = "SERVICE_DISABLED"
	ServiceNew      ServiceChangeType = "SERVICE_NEW"
	ServiceRemoved  ServiceChangeType = "SERVICE_REMOVED"
)

type ServiceChange struct {
	Type     ServiceChangeType
	Previous *services.Service
	Current  *services.Service
}

func DiffServices(previous, current []services.Service) []ServiceChange {
	p := map[string]services.Service{}
	c := map[string]services.Service{}
	for _, x := range previous {
		p[x.Name] = x
	}
	for _, x := range current {
		c[x.Name] = x
	}
	var out []ServiceChange
	for n, x := range c {
		y, ok := p[n]
		if !ok {
			xx := x
			out = append(out, ServiceChange{Type: ServiceNew, Current: &xx})
			continue
		}
		if y.ActiveState != "active" && x.ActiveState == "active" {
			yy, xx := y, x
			out = append(out, ServiceChange{Type: ServiceStarted, Previous: &yy, Current: &xx})
		}
		if y.ActiveState == "active" && x.ActiveState != "active" {
			yy, xx := y, x
			out = append(out, ServiceChange{Type: ServiceStopped, Previous: &yy, Current: &xx})
		}
		if !enabled(y.UnitFileState) && enabled(x.UnitFileState) {
			yy, xx := y, x
			out = append(out, ServiceChange{Type: ServiceEnabled, Previous: &yy, Current: &xx})
		}
		if enabled(y.UnitFileState) && !enabled(x.UnitFileState) {
			yy, xx := y, x
			out = append(out, ServiceChange{Type: ServiceDisabled, Previous: &yy, Current: &xx})
		}
	}
	for n, x := range p {
		if _, ok := c[n]; !ok {
			xx := x
			out = append(out, ServiceChange{Type: ServiceRemoved, Previous: &xx})
		}
	}
	return out
}
func enabled(s string) bool { return s == "enabled" || s == "enabled-runtime" }
