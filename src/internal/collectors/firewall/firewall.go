package firewall

import (
	"bufio"
	"os/exec"
	"sort"
	"strings"
)

type State struct {
	Backend    string   `json:"backend"`
	Enabled    bool     `json:"enabled"`
	Accessible bool     `json:"accessible"`
	Rules      []string `json:"rules"`
}

func Collect() State {
	if _, err := exec.LookPath("nft"); err == nil {
		if out, err := exec.Command("nft", "list", "ruleset").CombinedOutput(); err == nil {
			rules := normalize(string(out))
			return State{Backend: "nftables", Enabled: len(rules) > 0, Accessible: true, Rules: rules}
		}
	}
	if _, err := exec.LookPath("iptables-save"); err == nil {
		if out, err := exec.Command("iptables-save").CombinedOutput(); err == nil {
			rules := normalize(string(out))
			return State{Backend: "iptables", Enabled: len(rules) > 0, Accessible: true, Rules: rules}
		}
	}
	if _, err := exec.LookPath("ufw"); err == nil {
		if out, err := exec.Command("ufw", "status").CombinedOutput(); err == nil {
			txt := string(out)
			return State{Backend: "ufw", Enabled: strings.Contains(strings.ToLower(txt), "status: active"), Accessible: true, Rules: normalize(txt)}
		}
		return State{Backend: "ufw", Accessible: false}
	}
	if _, err := exec.LookPath("nft"); err == nil {
		return State{Backend: "nftables", Accessible: false}
	}
	if _, err := exec.LookPath("iptables-save"); err == nil {
		return State{Backend: "iptables", Accessible: false}
	}
	return State{Backend: "none", Accessible: true}
}
func normalize(in string) []string {
	var r []string
	s := bufio.NewScanner(strings.NewReader(in))
	for s.Scan() {
		x := strings.TrimSpace(s.Text())
		if x == "" || strings.HasPrefix(x, "#") {
			continue
		}
		r = append(r, x)
	}
	sort.Strings(r)
	return r
}
