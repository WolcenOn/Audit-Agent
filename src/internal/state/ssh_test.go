package state

import (
	sshcollector "audit-agent/internal/collectors/ssh"
	"testing"
)

func TestDiffSSHConfig(t *testing.T) {
	p := sshcollector.ConfigState{PermitRootLogin: "no", PasswordAuthentication: "no"}
	c := sshcollector.ConfigState{PermitRootLogin: "yes", PasswordAuthentication: "no"}
	ch := DiffSSHConfig(p, c)
	if len(ch) != 1 || ch[0].Setting != "PermitRootLogin" {
		t.Fatalf("unexpected: %#v", ch)
	}
}

func TestDiffSSHKeys(t *testing.T) {
	p := []sshcollector.KeyState{{User: "u", Path: "/h/.ssh/authorized_keys", Type: "ssh-ed25519", Fingerprint: "SHA256:a"}}
	c := []sshcollector.KeyState{{User: "u", Path: "/h/.ssh/authorized_keys", Type: "ssh-ed25519", Fingerprint: "SHA256:b"}}
	ch := DiffSSHKeys(p, c)
	if len(ch) != 2 {
		t.Fatalf("expected add+remove, got %#v", ch)
	}
}
