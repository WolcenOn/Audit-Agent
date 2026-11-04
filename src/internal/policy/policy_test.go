package policy

import (
	"audit-agent/internal/collectors/ports"
	sshcollector "audit-agent/internal/collectors/ssh"
	"os"
	"testing"
)

func TestLoadAndEvaluate(t *testing.T) {
	f, _ := os.CreateTemp("", "policy-*.yaml")
	defer os.Remove(f.Name())
	f.WriteString("version: 1\nenabled: true\nports:\n  allowed:\n    tcp:\n      - 22\nssh:\n  password_authentication:\n    allowed:\n      - no\n")
	f.Close()
	c, err := Load(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	vs := Evaluate(c, []ports.Port{{Protocol: "tcp", Address: "127.0.0.1", Port: 22}, {Protocol: "tcp", Address: "127.0.0.1", Port: 8080}}, nil, sshcollector.ConfigState{PasswordAuthentication: "no"})
	if len(vs) != 1 || vs[0].Rule != "network.allowed_ports" {
		t.Fatalf("%+v", vs)
	}
}
