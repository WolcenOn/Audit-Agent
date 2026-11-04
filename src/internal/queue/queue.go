package queue

import "time"

const (
	PriorityInfo     = 10
	PriorityWarning  = 50
	PriorityHigh     = 80
	PriorityCritical = 100
)

func PriorityForSeverity(severity string) int {
	switch severity {
	case "CRITICAL":
		return PriorityCritical
	case "HIGH":
		return PriorityHigh
	case "WARNING":
		return PriorityWarning
	default:
		return PriorityInfo
	}
}

// ExpiryForSeverity is deliberately conservative. Expired items are never
// deleted automatically by the queue layer; the future publisher decides when
// to prune them after recording that decision.
func ExpiryForSeverity(severity string, now time.Time) time.Time {
	switch severity {
	case "CRITICAL":
		return now.Add(30 * 24 * time.Hour)
	case "HIGH":
		return now.Add(14 * 24 * time.Hour)
	case "WARNING":
		return now.Add(7 * 24 * time.Hour)
	default:
		return now.Add(72 * time.Hour)
	}
}

// Backoff returns an exponential retry delay capped at 15 minutes.
func Backoff(attempts int) time.Duration {
	if attempts < 0 {
		attempts = 0
	}
	if attempts > 8 {
		attempts = 8
	}
	d := 5 * time.Second * time.Duration(1<<attempts)
	if d > 15*time.Minute {
		return 15 * time.Minute
	}
	return d
}
