package sshauth

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Attempt struct {
	Timestamp time.Time `json:"timestamp"`
	Type      string    `json:"type"`
	User      string    `json:"user,omitempty"`
	SourceIP  string    `json:"source_ip,omitempty"`
	Method    string    `json:"method,omitempty"`
	RawClass  string    `json:"raw_class,omitempty"`
}

type Summary struct {
	SourceIP      string   `json:"source_ip"`
	Attempts      int      `json:"attempts"`
	Users         []string `json:"users,omitempty"`
	WindowSeconds int      `json:"window_seconds"`
}

var (
	failedRe              = regexp.MustCompile(`Failed (?:password|publickey|keyboard-interactive) for (?:invalid user )?([^ ]+) from ([^ ]+)`)
	invalidUserRe         = regexp.MustCompile(`Invalid user ([^ ]+) from ([^ ]+)`)
	invalidCloseRe        = regexp.MustCompile(`(?:Connection closed|Disconnected) (?:by|from) invalid user ([^ ]+) ([^ ]+) port`)
	authenticatingCloseRe = regexp.MustCompile(`(?:Connection closed|Disconnected) (?:by|from) authenticating user ([^ ]+) ([^ ]+) port`)
	notAllowedRe          = regexp.MustCompile(`User ([^ ]+) from ([^ ]+) not allowed because`)
	acceptedRe            = regexp.MustCompile(`Accepted ([^ ]+) for ([^ ]+) from ([^ ]+)`)
)

type journalRow struct {
	Message  string `json:"MESSAGE"`
	Realtime string `json:"__REALTIME_TIMESTAMP"`
	PID      string `json:"_PID"`
}

func classifyMessage(message string, ts time.Time) (Attempt, bool) {
	if m := failedRe.FindStringSubmatch(message); len(m) == 3 {
		return Attempt{Timestamp: ts, Type: "SSH_LOGIN_FAILED", User: m[1], SourceIP: m[2], RawClass: "authentication_failure"}, true
	}
	if m := invalidUserRe.FindStringSubmatch(message); len(m) == 3 {
		return Attempt{Timestamp: ts, Type: "SSH_LOGIN_FAILED", User: m[1], SourceIP: m[2], RawClass: "invalid_user"}, true
	}
	if m := invalidCloseRe.FindStringSubmatch(message); len(m) == 3 {
		return Attempt{Timestamp: ts, Type: "SSH_LOGIN_FAILED", User: m[1], SourceIP: m[2], RawClass: "invalid_user_preauth_close"}, true
	}
	if m := authenticatingCloseRe.FindStringSubmatch(message); len(m) == 3 {
		return Attempt{Timestamp: ts, Type: "SSH_LOGIN_FAILED", User: m[1], SourceIP: m[2], RawClass: "auth_preauth_close"}, true
	}
	if m := notAllowedRe.FindStringSubmatch(message); len(m) == 3 {
		return Attempt{Timestamp: ts, Type: "SSH_LOGIN_FAILED", User: m[1], SourceIP: m[2], RawClass: "user_not_allowed"}, true
	}
	if m := acceptedRe.FindStringSubmatch(message); len(m) == 4 {
		typ := "SSH_LOGIN_SUCCESS"
		if m[2] == "root" {
			typ = "SSH_ROOT_LOGIN"
		}
		return Attempt{Timestamp: ts, Type: typ, Method: m[1], User: m[2], SourceIP: m[3], RawClass: "authentication_success"}, true
	}
	return Attempt{}, false
}

func CollectSince(since time.Time) ([]Attempt, time.Time, error) {
	// ssh.service is used by Ubuntu; sshd.service by several other distributions.
	arg := "@" + strconv.FormatFloat(float64(since.UnixNano())/1e9, 'f', 6, 64)
	cmd := exec.Command("journalctl", "-u", "ssh.service", "-u", "sshd.service", "--since", arg, "--no-pager", "-o", "json")
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return nil, since, fmt.Errorf("journalctl: %s", strings.TrimSpace(string(ee.Stderr)))
		}
		return nil, since, err
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	maxTS := since
	var attempts []Attempt
	// OpenSSH can emit both "Invalid user" and "Failed password" for the same
	// connection. Count at most one authentication failure per sshd child PID so
	// brute-force thresholds represent connection attempts rather than log lines.
	seenFailurePID := map[string]bool{}
	for scanner.Scan() {
		var row journalRow
		if json.Unmarshal(scanner.Bytes(), &row) != nil || row.Message == "" {
			continue
		}
		ts := parseRealtime(row.Realtime)
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		if !ts.After(since) {
			continue
		}
		if ts.After(maxTS) {
			maxTS = ts
		}
		if a, ok := classifyMessage(row.Message, ts); ok {
			if a.Type == "SSH_LOGIN_FAILED" {
				if row.PID != "" && seenFailurePID[row.PID] {
					continue
				}
				if row.PID != "" {
					seenFailurePID[row.PID] = true
				}
			}
			attempts = append(attempts, a)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, since, err
	}
	sort.Slice(attempts, func(i, j int) bool { return attempts[i].Timestamp.Before(attempts[j].Timestamp) })
	return attempts, maxTS, nil
}

type DebugResult struct {
	Since           string   `json:"since"`
	Failed          int      `json:"failed"`
	Success         int      `json:"success"`
	Root            int      `json:"root"`
	IgnoredAuthLike int      `json:"ignored_auth_like"`
	IgnoredSamples  []string `json:"ignored_samples,omitempty"`
}

func DebugSince(since time.Time) (DebugResult, error) {
	res := DebugResult{Since: since.UTC().Format(time.RFC3339)}
	arg := "@" + strconv.FormatFloat(float64(since.UnixNano())/1e9, 'f', 6, 64)
	cmd := exec.Command("journalctl", "-u", "ssh.service", "-u", "sshd.service", "--since", arg, "--no-pager", "-o", "json")
	out, err := cmd.Output()
	if err != nil {
		return res, err
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		var row journalRow
		if json.Unmarshal(scanner.Bytes(), &row) != nil || row.Message == "" {
			continue
		}
		ts := parseRealtime(row.Realtime)
		a, ok := classifyMessage(row.Message, ts)
		if ok {
			switch a.Type {
			case "SSH_LOGIN_FAILED":
				res.Failed++
			case "SSH_LOGIN_SUCCESS":
				res.Success++
			case "SSH_ROOT_LOGIN":
				res.Root++
			}
			continue
		}
		l := strings.ToLower(row.Message)
		if strings.Contains(l, "invalid user") || strings.Contains(l, "preauth") || strings.Contains(l, "authentication") || strings.Contains(l, "failed") {
			res.IgnoredAuthLike++
			if len(res.IgnoredSamples) < 12 {
				res.IgnoredSamples = append(res.IgnoredSamples, row.Message)
			}
		}
	}
	return res, scanner.Err()
}

func BruteForceSummaries(items []Attempt, threshold int, window time.Duration) []Summary {
	if threshold <= 0 {
		threshold = 5
	}
	groups := map[string][]Attempt{}
	for _, a := range items {
		if a.Type == "SSH_LOGIN_FAILED" && a.SourceIP != "" {
			groups[a.SourceIP] = append(groups[a.SourceIP], a)
		}
	}
	var out []Summary
	for ip, xs := range groups {
		if len(xs) < threshold {
			continue
		}
		sort.Slice(xs, func(i, j int) bool { return xs[i].Timestamp.Before(xs[j].Timestamp) })
		left := 0
		best := 0
		users := map[string]bool{}
		for right := range xs {
			for xs[right].Timestamp.Sub(xs[left].Timestamp) > window {
				left++
			}
			n := right - left + 1
			if n > best {
				best = n
				users = map[string]bool{}
				for k := left; k <= right; k++ {
					if xs[k].User != "" {
						users[xs[k].User] = true
					}
				}
			}
		}
		if best >= threshold {
			us := make([]string, 0, len(users))
			for u := range users {
				us = append(us, u)
			}
			sort.Strings(us)
			out = append(out, Summary{SourceIP: ip, Attempts: best, Users: us, WindowSeconds: int(window.Seconds())})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Attempts > out[j].Attempts })
	return out
}

func parseRealtime(s string) time.Time {
	us, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return time.Time{}
	}
	return time.Unix(0, us*1000).UTC()
}
