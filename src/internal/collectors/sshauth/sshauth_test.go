package sshauth

import (
	"testing"
	"time"
)

func TestBruteForceSummaries(t *testing.T) {
	now := time.Now().UTC()
	var xs []Attempt
	for i := 0; i < 6; i++ {
		xs = append(xs, Attempt{Timestamp: now.Add(time.Duration(i) * 20 * time.Second), Type: "SSH_LOGIN_FAILED", User: "root", SourceIP: "203.0.113.5"})
	}
	got := BruteForceSummaries(xs, 5, 2*time.Minute)
	if len(got) != 1 || got[0].Attempts < 5 || got[0].SourceIP != "203.0.113.5" {
		t.Fatalf("unexpected: %#v", got)
	}
}

func TestClassifyFailureVariants(t *testing.T) {
	ts := time.Now().UTC()
	cases := []string{
		"Failed password for invalid user bob from 203.0.113.9 port 444 ssh2",
		"Invalid user bob from 203.0.113.9 port 444",
		"Connection closed by invalid user bob 203.0.113.9 port 444 [preauth]",
		"Disconnected from invalid user bob 203.0.113.9 port 444 [preauth]",
		"Connection closed by authenticating user bob 203.0.113.9 port 444 [preauth]",
		"User bob from 203.0.113.9 not allowed because not listed in AllowUsers",
	}
	for _, msg := range cases {
		a, ok := classifyMessage(msg, ts)
		if !ok || a.Type != "SSH_LOGIN_FAILED" || a.SourceIP != "203.0.113.9" {
			t.Fatalf("not classified: %q => %#v %v", msg, a, ok)
		}
	}
}
