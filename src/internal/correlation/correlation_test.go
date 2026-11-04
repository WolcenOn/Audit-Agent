package correlation

import (
	"audit-agent/internal/events"
	"testing"
	"time"
)

func ev(id, typ, kind, subject string, at time.Time) events.Event {
	return events.Event{Schema: "1.0", EventID: id, AgentID: "test", Timestamp: at, Type: typ, Subject: events.Subject{Kind: kind, ID: subject}}
}
func TestPrivilegedSSHAccess(t *testing.T) {
	now := time.Now().UTC()
	got := Evaluate([]events.Event{
		ev("1", "USER_CREATED", "user", "alice", now.Add(-3*time.Minute)),
		ev("2", "SUDO_GRANTED", "user", "alice", now.Add(-2*time.Minute)),
		ev("3", "SSH_KEY_ADDED", "ssh_key", "alice:SHA256:test", now.Add(-time.Minute)),
	}, now)
	if len(got) != 1 {
		t.Fatalf("got %d incidents", len(got))
	}
	if got[0].Fingerprint != "privileged_ssh_access_created:alice" || got[0].Severity != "HIGH" {
		t.Fatalf("bad incident: %+v", got[0])
	}
}
func TestOutsideWindowDoesNotCorrelate(t *testing.T) {
	now := time.Now().UTC()
	got := Evaluate([]events.Event{
		ev("1", "USER_CREATED", "user", "alice", now.Add(-20*time.Minute)),
		ev("2", "SUDO_GRANTED", "user", "alice", now.Add(-2*time.Minute)),
		ev("3", "SSH_KEY_ADDED", "ssh_key", "alice:fp", now.Add(-time.Minute)),
	}, now)
	if len(got) != 0 {
		t.Fatalf("unexpected incident: %+v", got)
	}
}

func TestEvaluateTriggeredRequiresCurrentEvidence(t *testing.T) {
	now := time.Now().UTC()
	history := []events.Event{
		ev("1", "USER_CREATED", "user", "alice", now.Add(-3*time.Minute)),
		ev("2", "SUDO_GRANTED", "user", "alice", now.Add(-2*time.Minute)),
		ev("3", "SSH_KEY_ADDED", "ssh_key", "alice:fp", now.Add(-time.Minute)),
	}
	if got := EvaluateTriggered(history, nil, now); len(got) != 0 {
		t.Fatalf("retroactive incident: %+v", got)
	}
	if got := EvaluateTriggered(history, []events.Event{history[2]}, now); len(got) != 1 {
		t.Fatalf("expected triggered incident, got %d", len(got))
	}
}
