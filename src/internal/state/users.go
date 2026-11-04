package state

import "audit-agent/internal/collectors/users"

type UserChangeType string

const (
	UserCreated  UserChangeType = "USER_CREATED"
	UserRemoved  UserChangeType = "USER_REMOVED"
	UIDChanged   UserChangeType = "UID_CHANGED"
	ShellChanged UserChangeType = "SHELL_CHANGED"
)

type UserChange struct {
	Type     UserChangeType
	Previous *users.User
	Current  *users.User
}

func DiffUsers(previous, current []users.User) []UserChange {
	prev := map[string]users.User{}
	curr := map[string]users.User{}
	for _, u := range previous {
		prev[u.Name] = u
	}
	for _, u := range current {
		curr[u.Name] = u
	}

	var out []UserChange
	for name, c := range curr {
		p, ok := prev[name]
		if !ok {
			cc := c
			out = append(out, UserChange{Type: UserCreated, Current: &cc})
			continue
		}
		if p.UID != c.UID {
			pp, cc := p, c
			out = append(out, UserChange{Type: UIDChanged, Previous: &pp, Current: &cc})
		}
		if p.Shell != c.Shell {
			pp, cc := p, c
			out = append(out, UserChange{Type: ShellChanged, Previous: &pp, Current: &cc})
		}
	}
	for name, p := range prev {
		if _, ok := curr[name]; !ok {
			pp := p
			out = append(out, UserChange{Type: UserRemoved, Previous: &pp})
		}
	}
	return out
}
