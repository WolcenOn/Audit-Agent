package state

import (
	"audit-agent/internal/collectors/firewall"
	"testing"
)

func TestDiffFirewallRule(t *testing.T) {
	p := firewall.State{Accessible: true, Enabled: true, Rules: []string{"a"}}
	c := firewall.State{Accessible: true, Enabled: true, Rules: []string{"a", "b"}}
	d := DiffFirewall(p, c)
	if len(d) != 1 || d[0].Type != FirewallRuleAdded || d[0].Rule != "b" {
		t.Fatalf("got %#v", d)
	}
}
