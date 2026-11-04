package users

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

type User struct {
	Name  string `json:"name"`
	UID   int    `json:"uid"`
	GID   int    `json:"gid"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
}

func Collect() ([]User, error) {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return nil, fmt.Errorf("open /etc/passwd: %w", err)
	}
	defer f.Close()

	var result []User
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p := strings.Split(line, ":")
		if len(p) < 7 {
			continue
		}
		uid, err := strconv.Atoi(p[2])
		if err != nil {
			continue
		}
		gid, err := strconv.Atoi(p[3])
		if err != nil {
			continue
		}
		result = append(result, User{Name: p[0], UID: uid, GID: gid, Home: p[5], Shell: p[6]})
	}
	if err := s.Err(); err != nil {
		return nil, fmt.Errorf("scan /etc/passwd: %w", err)
	}
	return result, nil
}
