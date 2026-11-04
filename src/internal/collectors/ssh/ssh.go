package ssh

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"audit-agent/internal/collectors/users"
)

type ConfigState struct {
	PermitRootLogin        string `json:"permit_root_login"`
	PasswordAuthentication string `json:"password_authentication"`
	Source                 string `json:"source"`
}

type KeyState struct {
	User        string `json:"user"`
	Path        string `json:"path"`
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
}

func CollectConfig() ConfigState {
	if st, ok := collectEffective(); ok {
		return st
	}
	return collectParsedConfig("/etc/ssh/sshd_config")
}

func collectEffective() (ConfigState, bool) {
	candidates := []string{"/usr/sbin/sshd", "/usr/bin/sshd", "sshd"}
	var bin string
	for _, c := range candidates {
		if strings.Contains(c, "/") {
			if _, err := os.Stat(c); err == nil {
				bin = c
				break
			}
		} else if p, err := exec.LookPath(c); err == nil {
			bin = p
			break
		}
	}
	if bin == "" {
		return ConfigState{}, false
	}
	cmd := exec.Command(bin, "-T")
	out, err := cmd.Output()
	if err != nil {
		return ConfigState{}, false
	}
	st := ConfigState{Source: "sshd -T"}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "permitrootlogin":
			st.PermitRootLogin = strings.ToLower(fields[1])
		case "passwordauthentication":
			st.PasswordAuthentication = strings.ToLower(fields[1])
		}
	}
	return st, st.PermitRootLogin != "" && st.PasswordAuthentication != ""
}

// collectParsedConfig follows top-level Include directives in sshd_config and
// applies OpenSSH's "first obtained value wins" behavior for the two settings
// monitored by the MVP. Match blocks are intentionally ignored because their
// result depends on connection context; the collector reports global defaults.
// If a setting is not explicitly configured, the OpenSSH defaults are used.
func collectParsedConfig(path string) ConfigState {
	st := ConfigState{Source: "parsed sshd_config + defaults"}
	visited := map[string]bool{}
	parseConfigFile(path, &st, visited)

	// Portable OpenSSH defaults. Distribution snippets are parsed before these
	// defaults are applied, so explicit Ubuntu/cloud-init settings still win.
	if st.PermitRootLogin == "" {
		st.PermitRootLogin = "prohibit-password"
	}
	if st.PasswordAuthentication == "" {
		st.PasswordAuthentication = "yes"
	}
	return st
}

func parseConfigFile(path string, st *ConfigState, visited map[string]bool) {
	clean := filepath.Clean(path)
	if visited[clean] {
		return
	}
	visited[clean] = true

	f, err := os.Open(clean)
	if err != nil {
		return
	}
	defer f.Close()

	inMatch := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		if key == "match" {
			inMatch = true
			continue
		}
		if inMatch {
			continue
		}

		if key == "include" {
			for _, pattern := range fields[1:] {
				if !filepath.IsAbs(pattern) {
					pattern = filepath.Join(filepath.Dir(clean), pattern)
				}
				matches, _ := filepath.Glob(pattern)
				sort.Strings(matches)
				for _, m := range matches {
					parseConfigFile(m, st, visited)
				}
			}
			continue
		}

		val := strings.ToLower(fields[1])
		switch key {
		case "permitrootlogin":
			if st.PermitRootLogin == "" {
				st.PermitRootLogin = val
			}
		case "passwordauthentication":
			if st.PasswordAuthentication == "" {
				st.PasswordAuthentication = val
			}
		}
	}
}

func CollectKeys(us []users.User) []KeyState {
	var out []KeyState
	for _, u := range us {
		if u.Home == "" || u.Home == "/nonexistent" {
			continue
		}
		p := filepath.Join(u.Home, ".ssh", "authorized_keys")
		out = append(out, collectKeyFile(u.Name, p)...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].User == out[j].User {
			if out[i].Path == out[j].Path {
				return out[i].Fingerprint < out[j].Fingerprint
			}
			return out[i].Path < out[j].Path
		}
		return out[i].User < out[j].User
	})
	return out
}

func collectKeyFile(user, path string) []KeyState {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []KeyState
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		idx := -1
		for i, field := range fields {
			if strings.HasPrefix(field, "ssh-") || strings.HasPrefix(field, "ecdsa-") || strings.HasPrefix(field, "sk-") {
				if i+1 < len(fields) {
					idx = i
					break
				}
			}
		}
		if idx < 0 {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(fields[idx+1])
		if err != nil {
			continue
		}
		sum := sha256.Sum256(blob)
		out = append(out, KeyState{User: user, Path: path, Type: fields[idx], Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])})
	}
	return out
}
