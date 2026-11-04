package state

import "audit-agent/internal/collectors/groups"

type SudoChangeType string

const (
	SudoGranted SudoChangeType = "SUDO_GRANTED"
	SudoRemoved SudoChangeType = "SUDO_REMOVED"
)

type SudoChange struct {
	Type SudoChangeType
	User string
}

func DiffSudo(previous, current []groups.Group) []SudoChange {
	prev := groupMembers(previous, "sudo")
	curr := groupMembers(current, "sudo")

	var out []SudoChange
	for user := range curr {
		if _, ok := prev[user]; !ok {
			out = append(out, SudoChange{Type: SudoGranted, User: user})
		}
	}
	for user := range prev {
		if _, ok := curr[user]; !ok {
			out = append(out, SudoChange{Type: SudoRemoved, User: user})
		}
	}
	return out
}

func groupMembers(gs []groups.Group, name string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, g := range gs {
		if g.Name != name {
			continue
		}
		for _, member := range g.Members {
			if member != "" {
				out[member] = struct{}{}
			}
		}
		break
	}
	return out
}
