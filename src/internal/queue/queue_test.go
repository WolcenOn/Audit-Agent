package queue

import (
	"testing"
	"time"
)

func TestPriorityForSeverity(t *testing.T) {
	cases := map[string]int{"INFO": 10, "WARNING": 50, "HIGH": 80, "CRITICAL": 100}
	for sev, want := range cases {
		if got := PriorityForSeverity(sev); got != want {
			t.Fatalf("%s: got %d want %d", sev, got, want)
		}
	}
}

func TestBackoffIsCapped(t *testing.T) {
	if Backoff(0) != 5*time.Second {
		t.Fatalf("first backoff should be 5s")
	}
	if Backoff(50) != 15*time.Minute {
		t.Fatalf("backoff should cap at 15m")
	}
}

func TestExpiryCriticalLongerThanInfo(t *testing.T) {
	now := time.Unix(0, 0)
	if !ExpiryForSeverity("CRITICAL", now).After(ExpiryForSeverity("INFO", now)) {
		t.Fatal("critical expiry should be later than info")
	}
}
