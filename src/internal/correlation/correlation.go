package correlation

import (
	"sort"
	"strings"
	"time"

	"audit-agent/internal/events"
)

const DefaultWindow = 15 * time.Minute

type Incident struct {
	ID          string    `json:"id"`
	Rule        string    `json:"rule"`
	Fingerprint string    `json:"fingerprint"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"`
	Subject     string    `json:"subject"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	EventIDs    []string  `json:"event_ids"`
	Status      string    `json:"status"`
}

// Evaluate applies deterministic, explainable correlation rules. It does not
// mutate state and produces stable fingerprints so storage can deduplicate.
func Evaluate(es []events.Event, now time.Time) []Incident {
	cutoff := now.Add(-DefaultWindow)
	byUser := map[string][]events.Event{}
	for _, e := range es {
		if e.Timestamp.Before(cutoff) || e.Timestamp.After(now.Add(time.Minute)) {
			continue
		}
		user := correlatedUser(e)
		if user != "" {
			byUser[user] = append(byUser[user], e)
		}
	}
	var out []Incident
	for user, xs := range byUser {
		sort.Slice(xs, func(i, j int) bool { return xs[i].Timestamp.Before(xs[j].Timestamp) })
		var created, sudo, key *events.Event
		for i := range xs {
			e := &xs[i]
			switch e.Type {
			case "USER_CREATED":
				if created == nil {
					created = e
				}
			case "SUDO_GRANTED":
				if sudo == nil {
					sudo = e
				}
			case "SSH_KEY_ADDED":
				if key == nil {
					key = e
				}
			}
		}
		if created != nil && sudo != nil && key != nil && !sudo.Timestamp.Before(created.Timestamp) && !key.Timestamp.Before(created.Timestamp) {
			ids := []string{created.EventID, sudo.EventID, key.EventID}
			first, last := created.Timestamp, created.Timestamp
			for _, e := range []*events.Event{sudo, key} {
				if e.Timestamp.Before(first) {
					first = e.Timestamp
				}
				if e.Timestamp.After(last) {
					last = e.Timestamp
				}
			}
			out = append(out, Incident{
				Rule: "privileged_ssh_access_created", Fingerprint: "privileged_ssh_access_created:" + user,
				Title: "New privileged SSH access path created", Severity: "HIGH", Subject: user,
				FirstSeen: first, LastSeen: last, EventIDs: ids, Status: "open",
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.Before(out[j].LastSeen) })
	return out
}

// EvaluateTriggered returns only incidents whose evidence includes at least one
// event from the current scan. This prevents an upgrade from retroactively
// creating incidents solely from old event history.
func EvaluateTriggered(history, current []events.Event, now time.Time) []Incident {
	all := Evaluate(history, now)
	if len(current) == 0 {
		return nil
	}
	triggers := map[string]struct{}{}
	for _, e := range current {
		triggers[e.EventID] = struct{}{}
	}
	var out []Incident
	for _, in := range all {
		matched := false
		for _, id := range in.EventIDs {
			if _, ok := triggers[id]; ok {
				matched = true
				break
			}
		}
		if matched {
			out = append(out, in)
		}
	}
	return out
}

func correlatedUser(e events.Event) string {
	switch e.Type {
	case "USER_CREATED", "SUDO_GRANTED":
		if e.Subject.Kind == "user" {
			return e.Subject.ID
		}
	case "SSH_KEY_ADDED":
		if e.Subject.Kind == "ssh_key" {
			if p := strings.IndexByte(e.Subject.ID, ':'); p > 0 {
				return e.Subject.ID[:p]
			}
		}
	}
	return ""
}
