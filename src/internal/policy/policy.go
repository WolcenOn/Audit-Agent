package policy

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"audit-agent/internal/collectors/groups"
	"audit-agent/internal/collectors/ports"
	sshcollector "audit-agent/internal/collectors/ssh"
)

type Config struct {
	Enabled                       bool
	EnforcePorts                  bool
	AllowedTCPPorts               map[int]bool
	EnforceSudo                   bool
	AllowedSudoUsers              map[string]bool
	EnforcePermitRootLogin        bool
	AllowedPermitRootLogin        map[string]bool
	EnforcePasswordAuthentication bool
	AllowedPasswordAuthentication map[string]bool
}

type Violation struct {
	Rule     string `json:"rule"`
	Subject  string `json:"subject"`
	Detail   string `json:"detail"`
	Severity string `json:"severity"`
}

func (v Violation) ID() string { return v.Rule + "|" + v.Subject }

func Load(path string) (Config, error) {
	cfg := Config{AllowedTCPPorts: map[int]bool{}, AllowedSudoUsers: map[string]bool{}, AllowedPermitRootLogin: map[string]bool{}, AllowedPasswordAuthentication: map[string]bool{}}
	f, err := os.Open(path)
	if err != nil {
		return cfg, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	stack := map[int]string{}
	for scanner.Scan() {
		raw := scanner.Text()
		if i := strings.Index(raw, "#"); i >= 0 {
			raw = raw[:i]
		}
		if strings.TrimSpace(raw) == "" {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		line := strings.TrimSpace(raw)
		for k := range stack {
			if k >= indent {
				delete(stack, k)
			}
		}
		if strings.HasPrefix(line, "- ") {
			val := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "- ")), "\"'")
			pathKey := buildPath(stack)
			switch pathKey {
			case "ports.allowed.tcp":
				n, e := strconv.Atoi(val)
				if e != nil || n < 1 || n > 65535 {
					return cfg, fmt.Errorf("invalid TCP port %q", val)
				}
				cfg.EnforcePorts = true
				cfg.AllowedTCPPorts[n] = true
			case "sudo.allowed_users":
				cfg.EnforceSudo = true
				cfg.AllowedSudoUsers[val] = true
			case "ssh.permit_root_login.allowed":
				cfg.EnforcePermitRootLogin = true
				cfg.AllowedPermitRootLogin[strings.ToLower(val)] = true
			case "ssh.password_authentication.allowed":
				cfg.EnforcePasswordAuthentication = true
				cfg.AllowedPasswordAuthentication[strings.ToLower(val)] = true
			default:
				return cfg, fmt.Errorf("unsupported list at %s", pathKey)
			}
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			return cfg, fmt.Errorf("invalid policy line: %s", line)
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		if val == "" {
			stack[indent] = key
			continue
		}
		full := buildPathWith(stack, key)
		switch full {
		case "version":
			if val != "1" {
				return cfg, fmt.Errorf("unsupported policy version %s", val)
			}
		case "enabled":
			cfg.Enabled = strings.EqualFold(val, "true")
		default:
			return cfg, fmt.Errorf("unsupported policy key %s", full)
		}
	}
	if err := scanner.Err(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func buildPath(stack map[int]string) string {
	ks := make([]int, 0, len(stack))
	for k := range stack {
		ks = append(ks, k)
	}
	sort.Ints(ks)
	vals := make([]string, 0, len(ks))
	for _, k := range ks {
		vals = append(vals, stack[k])
	}
	return strings.Join(vals, ".")
}
func buildPathWith(stack map[int]string, key string) string {
	p := buildPath(stack)
	if p == "" {
		return key
	}
	return p + "." + key
}

func Evaluate(cfg Config, ps []ports.Port, gs []groups.Group, ssh sshcollector.ConfigState) []Violation {
	if !cfg.Enabled {
		return nil
	}
	out := []Violation{}
	if cfg.EnforcePorts {
		seen := map[int]bool{}
		for _, p := range ps {
			if p.Protocol != "tcp" || seen[p.Port] {
				continue
			}
			seen[p.Port] = true
			if !cfg.AllowedTCPPorts[p.Port] {
				out = append(out, Violation{Rule: "network.allowed_ports", Subject: fmt.Sprintf("tcp/%d", p.Port), Detail: "listening TCP port is not allowed", Severity: "HIGH"})
			}
		}
	}
	if cfg.EnforceSudo {
		for _, g := range gs {
			if g.Name == "sudo" {
				for _, u := range g.Members {
					if !cfg.AllowedSudoUsers[u] {
						out = append(out, Violation{Rule: "privilege.allowed_sudo_users", Subject: u, Detail: "user is member of sudo but is not allowed", Severity: "HIGH"})
					}
				}
			}
		}
	}
	if cfg.EnforcePermitRootLogin && !cfg.AllowedPermitRootLogin[strings.ToLower(ssh.PermitRootLogin)] {
		out = append(out, Violation{Rule: "ssh.permit_root_login", Subject: "PermitRootLogin", Detail: "effective value=" + ssh.PermitRootLogin, Severity: "HIGH"})
	}
	if cfg.EnforcePasswordAuthentication && !cfg.AllowedPasswordAuthentication[strings.ToLower(ssh.PasswordAuthentication)] {
		out = append(out, Violation{Rule: "ssh.password_authentication", Subject: "PasswordAuthentication", Detail: "effective value=" + ssh.PasswordAuthentication, Severity: "HIGH"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}

type Change struct {
	Type     string
	Previous *Violation
	Current  *Violation
}

func Diff(prev, cur []Violation) []Change {
	pm := map[string]Violation{}
	cm := map[string]Violation{}
	for _, v := range prev {
		pm[v.ID()] = v
	}
	for _, v := range cur {
		cm[v.ID()] = v
	}
	var out []Change
	for id, v := range cm {
		if _, ok := pm[id]; !ok {
			vv := v
			out = append(out, Change{Type: "POLICY_VIOLATION", Current: &vv})
		}
	}
	for id, v := range pm {
		if _, ok := cm[id]; !ok {
			vv := v
			out = append(out, Change{Type: "POLICY_RESTORED", Previous: &vv})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a := ""
		b := ""
		if out[i].Current != nil {
			a = out[i].Current.ID()
		} else {
			a = out[i].Previous.ID()
		}
		if out[j].Current != nil {
			b = out[j].Current.ID()
		} else {
			b = out[j].Previous.ID()
		}
		return a < b
	})
	return out
}
