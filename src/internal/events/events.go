package events

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"time"

	sshcollector "audit-agent/internal/collectors/ssh"
	sshauth "audit-agent/internal/collectors/sshauth"
	"audit-agent/internal/policy"
	"audit-agent/internal/state"
)

type Subject struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

type Event struct {
	Schema    string    `json:"schema"`
	EventID   string    `json:"event_id"`
	AgentID   string    `json:"agent_id"`
	Timestamp time.Time `json:"timestamp"`
	Category  string    `json:"category"`
	Type      string    `json:"type"`
	Severity  string    `json:"severity"`
	Subject   Subject   `json:"subject"`
	Previous  any       `json:"previous,omitempty"`
	Current   any       `json:"current,omitempty"`
}

func base(category, typ, severity, kind, id string, previous, current any) Event {
	return Event{
		Schema: "1.0", EventID: newID(), AgentID: agentID(), Timestamp: time.Now().UTC(),
		Category: category, Type: typ, Severity: severity,
		Subject: Subject{Kind: kind, ID: id}, Previous: previous, Current: current,
	}
}

func FromUserChange(c state.UserChange) Event {
	id := "unknown"
	if c.Current != nil {
		id = c.Current.Name
	}
	if c.Previous != nil {
		id = c.Previous.Name
	}
	severity := "INFO"
	if c.Type == state.UIDChanged {
		severity = "WARNING"
	}
	return base("identity", string(c.Type), severity, "user", id, c.Previous, c.Current)
}

func FromSudoChange(c state.SudoChange) Event {
	previous := any(nil)
	current := any(nil)
	if c.Type == state.SudoGranted {
		current = map[string]any{"group": "sudo", "granted": true}
	} else {
		previous = map[string]any{"group": "sudo", "granted": true}
		current = map[string]any{"group": "sudo", "granted": false}
	}
	return base("privilege", string(c.Type), "WARNING", "user", c.User, previous, current)
}

func FromPortChange(c state.PortChange) Event {
	id := "unknown"
	if c.Current != nil {
		id = c.Current.ID()
	}
	if c.Previous != nil {
		id = c.Previous.ID()
	}
	severity := "WARNING"
	if c.Type == state.PortClosed {
		severity = "INFO"
	}
	return base("network", string(c.Type), severity, "socket", id, c.Previous, c.Current)
}

func FromFileChange(c state.FileChange) Event {
	id := "unknown"
	if c.Current != nil {
		id = c.Current.Path
	}
	if c.Previous != nil {
		id = c.Previous.Path
	}
	severity := "WARNING"
	switch c.Type {
	case state.FileDeleted, state.FileOwnerChanged, state.FilePermissionChanged:
		severity = "HIGH"
	}
	return base("file", string(c.Type), severity, "file", id, c.Previous, c.Current)
}

func FromSSHAuthAttempt(a sshauth.Attempt) Event {
	sev := "INFO"
	if a.Type == "SSH_LOGIN_FAILED" {
		sev = "WARNING"
	}
	if a.Type == "SSH_ROOT_LOGIN" {
		sev = "HIGH"
	}
	id := a.SourceIP
	if id == "" {
		id = "unknown"
	}
	e := base("authentication", a.Type, sev, "source_ip", id, nil, map[string]any{"user": a.User, "source_ip": a.SourceIP, "method": a.Method})
	e.Timestamp = a.Timestamp.UTC()
	return e
}

func NewSSHNewSource(a sshauth.Attempt) Event {
	e := base("authentication", "SSH_LOGIN_NEW_SOURCE", "WARNING", "source_ip", a.SourceIP, nil, map[string]any{"user": a.User, "source_ip": a.SourceIP, "method": a.Method, "first_seen": true})
	e.Timestamp = a.Timestamp.UTC()
	return e
}

func NewSSHBruteForce(s sshauth.Summary, ts time.Time) Event {
	e := base("attack", "SSH_BRUTE_FORCE_SUSPECTED", "HIGH", "source_ip", s.SourceIP, nil, map[string]any{"source_ip": s.SourceIP, "attempts": s.Attempts, "users": s.Users, "window_seconds": s.WindowSeconds})
	e.Timestamp = ts.UTC()
	return e
}

func FromSSHConfigChange(c state.SSHConfigChange) Event {
	severity := "WARNING"
	if (c.Setting == "PermitRootLogin" && (c.Current == "yes" || c.Current == "without-password" || c.Current == "prohibit-password")) ||
		(c.Setting == "PasswordAuthentication" && c.Current == "yes") {
		severity = "HIGH"
	}
	return base("ssh", "SSH_CONFIG_CHANGED", severity, "ssh_setting", c.Setting,
		map[string]any{"value": c.Previous}, map[string]any{"value": c.Current})
}

func FromSSHKeyChange(c state.SSHKeyChange) Event {
	var k *sshcollector.KeyState
	severity := "WARNING"
	if c.Current != nil {
		k = c.Current
	} else {
		k = c.Previous
		severity = "INFO"
	}
	id := "unknown"
	if k != nil {
		id = k.User + ":" + k.Fingerprint
	}
	return base("ssh", string(c.Type), severity, "ssh_key", id, c.Previous, c.Current)
}

func FromServiceChange(c state.ServiceChange) Event {
	id := "unknown"
	if c.Current != nil {
		id = c.Current.Name
	} else if c.Previous != nil {
		id = c.Previous.Name
	}
	sev := "INFO"
	if c.Type == state.ServiceNew || c.Type == state.ServiceEnabled {
		sev = "WARNING"
	}
	return base("service", string(c.Type), sev, "service", id, c.Previous, c.Current)
}

func FromPackageChange(c state.PackageChange) Event {
	id := "unknown"
	if c.Current != nil {
		id = c.Current.Name
	} else if c.Previous != nil {
		id = c.Previous.Name
	}
	sev := "INFO"
	if c.Type == state.PackageInstalled {
		sev = "WARNING"
	}
	return base("package", string(c.Type), sev, "package", id, c.Previous, c.Current)
}

func FromFirewallChange(c state.FirewallChange) Event {
	id := c.Rule
	if id == "" {
		id = "firewall"
	}
	sev := "WARNING"
	if c.Type == state.FirewallDisabled {
		sev = "HIGH"
	}
	if c.Type == state.FirewallRuleRemoved {
		sev = "INFO"
	}
	prev := any(c.Previous)
	curr := any(c.Current)
	if c.Rule != "" {
		if c.Type == state.FirewallRuleAdded {
			prev = nil
			curr = map[string]any{"rule": c.Rule}
		} else if c.Type == state.FirewallRuleRemoved {
			prev = map[string]any{"rule": c.Rule}
			curr = nil
		}
	}
	return base("firewall", string(c.Type), sev, "firewall_rule", id, prev, curr)
}

func FromPolicyChange(c policy.Change) Event {
	var v *policy.Violation
	severity := "INFO"
	if c.Current != nil {
		v = c.Current
		severity = c.Current.Severity
	} else {
		v = c.Previous
	}
	id := "unknown"
	current := any(nil)
	previous := any(nil)
	if v != nil {
		id = v.Rule + ":" + v.Subject
		payload := map[string]any{"rule": v.Rule, "subject": v.Subject, "detail": v.Detail}
		if c.Current != nil {
			current = payload
		} else {
			previous = payload
			current = map[string]any{"restored": true}
		}
	}
	return base("policy", c.Type, severity, "policy", id, previous, current)
}

func NewIncident(rule, fingerprint, title, severity, subject string, eventIDs []string) Event {
	current := map[string]any{"rule": rule, "fingerprint": fingerprint, "title": title, "event_ids": eventIDs, "status": "open"}
	return base("incident", "INCIDENT_CREATED", severity, "incident", fingerprint, nil, current)
}

func agentID() string {
	id := os.Getenv("AUDIT_AGENT_ID")
	if id == "" {
		return "local"
	}
	return id
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func Summary(e Event) string {
	return fmt.Sprintf("%-7s %-24s %s", e.Severity, e.Type, e.Subject.ID)
}
