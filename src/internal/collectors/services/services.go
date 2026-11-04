package services

import (
	"bufio"
	"os"
	"os/exec"
	"path"
	"sort"
	"strings"
)

const defaultExclude = "user@*.service,user-runtime-dir@*.service,packagekit.service,modprobe@*.service"

type Service struct {
	Name          string `json:"name"`
	LoadState     string `json:"load_state"`
	ActiveState   string `json:"active_state"`
	SubState      string `json:"sub_state"`
	UnitFileState string `json:"unit_file_state"`
}

// ExcludePatterns returns the configured service-name globs. The installer sets
// a conservative default for session/transient units that otherwise generate
// repeated state noise. Set AUDIT_AGENT_SERVICE_EXCLUDE=none to disable filtering.
func ExcludePatterns() []string {
	raw, ok := os.LookupEnv("AUDIT_AGENT_SERVICE_EXCLUDE")
	if !ok || strings.TrimSpace(raw) == "" {
		raw = defaultExclude
	}
	if strings.EqualFold(strings.TrimSpace(raw), "none") {
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func Excluded(name string) bool {
	for _, pattern := range ExcludePatterns() {
		matched, err := path.Match(pattern, name)
		if err == nil && matched {
			return true
		}
	}
	return false
}

// Filter applies the same exclusion policy to an already-stored snapshot. This
// is important on upgrades: newly excluded services disappear silently from the
// state database instead of producing one-off SERVICE_REMOVED false positives.
func Filter(in []Service) []Service {
	out := make([]Service, 0, len(in))
	for _, s := range in {
		if !Excluded(s.Name) {
			out = append(out, s)
		}
	}
	return out
}

func Collect() ([]Service, error) {
	states := map[string]*Service{}
	out, err := exec.Command("systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain", "--no-pager").Output()
	if err != nil {
		return nil, err
	}
	s := bufio.NewScanner(strings.NewReader(string(out)))
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 4 {
			continue
		}
		name := strings.TrimPrefix(f[0], "●")
		if name == "" || !strings.HasSuffix(name, ".service") || Excluded(name) {
			continue
		}
		states[name] = &Service{Name: name, LoadState: f[1], ActiveState: f[2], SubState: f[3]}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	files, _ := exec.Command("systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager").Output()
	s = bufio.NewScanner(strings.NewReader(string(files)))
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 2 {
			continue
		}
		name := f[0]
		if Excluded(name) {
			continue
		}
		st, ok := states[name]
		if !ok {
			st = &Service{Name: name, LoadState: "not-loaded", ActiveState: "inactive", SubState: "dead"}
			states[name] = st
		}
		st.UnitFileState = f[1]
	}
	var result []Service
	for _, st := range states {
		result = append(result, *st)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}
