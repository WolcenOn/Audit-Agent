package state

import (
	"sort"

	"audit-agent/internal/collectors/ports"
)

type PortChangeType string

const (
	PortOpened PortChangeType = "PORT_OPENED"
	PortClosed PortChangeType = "PORT_CLOSED"
)

type PortChange struct {
	Type     PortChangeType
	Previous *ports.Port
	Current  *ports.Port
}

func DiffPorts(previous, current []ports.Port) []PortChange {
	prev := make(map[string]ports.Port, len(previous))
	curr := make(map[string]ports.Port, len(current))
	for _, p := range previous {
		prev[p.ID()] = p
	}
	for _, p := range current {
		curr[p.ID()] = p
	}

	var out []PortChange
	for id, p := range curr {
		if _, ok := prev[id]; !ok {
			pp := p
			out = append(out, PortChange{Type: PortOpened, Current: &pp})
		}
	}
	for id, p := range prev {
		if _, ok := curr[id]; !ok {
			pp := p
			out = append(out, PortChange{Type: PortClosed, Previous: &pp})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		var a, b string
		if out[i].Current != nil {
			a = out[i].Current.ID()
		} else {
			a = out[i].Previous.ID()
		}
		if out[j].Current != nil {
			b = out[j].Current.ID()
		} else {
			b = out[j].Previous.ID()
		}
		if a == b {
			return out[i].Type < out[j].Type
		}
		return a < b
	})
	return out
}
