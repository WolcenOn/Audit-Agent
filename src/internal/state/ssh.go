package state

import (
	sshcollector "audit-agent/internal/collectors/ssh"
	"sort"
)

type SSHConfigChange struct {
	Setting  string
	Previous string
	Current  string
}

type SSHKeyChangeType string

const (
	SSHKeyAdded   SSHKeyChangeType = "SSH_KEY_ADDED"
	SSHKeyRemoved SSHKeyChangeType = "SSH_KEY_REMOVED"
)

type SSHKeyChange struct {
	Type     SSHKeyChangeType
	Previous *sshcollector.KeyState
	Current  *sshcollector.KeyState
}

func DiffSSHConfig(prev, curr sshcollector.ConfigState) []SSHConfigChange {
	var out []SSHConfigChange
	// An empty previous value can occur when upgrading from an older collector
	// that could not resolve effective SSH settings. Treat the first populated
	// value as bootstrap data rather than a security-relevant configuration change.
	if prev.PermitRootLogin != "" && prev.PermitRootLogin != curr.PermitRootLogin {
		out = append(out, SSHConfigChange{Setting: "PermitRootLogin", Previous: prev.PermitRootLogin, Current: curr.PermitRootLogin})
	}
	if prev.PasswordAuthentication != "" && prev.PasswordAuthentication != curr.PasswordAuthentication {
		out = append(out, SSHConfigChange{Setting: "PasswordAuthentication", Previous: prev.PasswordAuthentication, Current: curr.PasswordAuthentication})
	}
	return out
}

func keyID(k sshcollector.KeyState) string { return k.User + "|" + k.Path + "|" + k.Fingerprint }

func DiffSSHKeys(prev, curr []sshcollector.KeyState) []SSHKeyChange {
	pm := map[string]sshcollector.KeyState{}
	cm := map[string]sshcollector.KeyState{}
	for _, k := range prev {
		pm[keyID(k)] = k
	}
	for _, k := range curr {
		cm[keyID(k)] = k
	}
	var out []SSHKeyChange
	for id, k := range cm {
		if _, ok := pm[id]; !ok {
			kk := k
			out = append(out, SSHKeyChange{Type: SSHKeyAdded, Current: &kk})
		}
	}
	for id, k := range pm {
		if _, ok := cm[id]; !ok {
			kk := k
			out = append(out, SSHKeyChange{Type: SSHKeyRemoved, Previous: &kk})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ai, aj := "", ""
		if out[i].Current != nil {
			ai = keyID(*out[i].Current)
		} else {
			ai = keyID(*out[i].Previous)
		}
		if out[j].Current != nil {
			aj = keyID(*out[j].Current)
		} else {
			aj = keyID(*out[j].Previous)
		}
		return ai < aj
	})
	return out
}
