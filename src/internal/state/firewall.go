package state

import "audit-agent/internal/collectors/firewall"

type FirewallChangeType string

const (
	FirewallRuleAdded   FirewallChangeType = "FIREWALL_RULE_ADDED"
	FirewallRuleRemoved FirewallChangeType = "FIREWALL_RULE_REMOVED"
	FirewallEnabled     FirewallChangeType = "FIREWALL_ENABLED"
	FirewallDisabled    FirewallChangeType = "FIREWALL_DISABLED"
)

type FirewallChange struct {
	Type     FirewallChangeType
	Rule     string
	Previous *firewall.State
	Current  *firewall.State
}

func DiffFirewall(p, c firewall.State) []FirewallChange {
	if !p.Accessible || !c.Accessible {
		return nil
	}
	var out []FirewallChange
	if !p.Enabled && c.Enabled {
		pp, cc := p, c
		out = append(out, FirewallChange{Type: FirewallEnabled, Previous: &pp, Current: &cc})
	}
	if p.Enabled && !c.Enabled {
		pp, cc := p, c
		out = append(out, FirewallChange{Type: FirewallDisabled, Previous: &pp, Current: &cc})
	}
	pm := map[string]bool{}
	cm := map[string]bool{}
	for _, r := range p.Rules {
		pm[r] = true
	}
	for _, r := range c.Rules {
		cm[r] = true
	}
	for r := range cm {
		if !pm[r] {
			out = append(out, FirewallChange{Type: FirewallRuleAdded, Rule: r})
		}
	}
	for r := range pm {
		if !cm[r] {
			out = append(out, FirewallChange{Type: FirewallRuleRemoved, Rule: r})
		}
	}
	return out
}
