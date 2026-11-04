package groups

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

type Group struct {
	Name    string   `json:"name"`
	GID     int      `json:"gid"`
	Members []string `json:"members"`
}

func Collect() ([]Group, error) {
	return CollectFile("/etc/group")
}

func CollectFile(path string) ([]Group, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []Group
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) != 4 {
			return nil, fmt.Errorf("invalid group entry: %q", line)
		}
		gid, err := strconv.Atoi(parts[2])
		if err != nil {
			return nil, fmt.Errorf("invalid gid for group %q: %w", parts[0], err)
		}
		var members []string
		if parts[3] != "" {
			members = strings.Split(parts[3], ",")
			sort.Strings(members)
		}
		out = append(out, Group{Name: parts[0], GID: gid, Members: members})
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
