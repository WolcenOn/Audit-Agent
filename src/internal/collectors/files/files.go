package files

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"sort"
	"syscall"
)

type FileState struct {
	Path          string `json:"path"`
	Exists        bool   `json:"exists"`
	Mode          uint32 `json:"mode"`
	UID           uint32 `json:"uid"`
	GID           uint32 `json:"gid"`
	Size          int64  `json:"size"`
	ModTimeUnixNS int64  `json:"mtime_unix_ns"`
	SHA256        string `json:"sha256,omitempty"`
	HashAvailable bool   `json:"hash_available"`
}

var DefaultWatch = []string{
	"/etc/passwd",
	"/etc/shadow",
	"/etc/group",
	"/etc/sudoers",
	"/etc/ssh/sshd_config",
}

func WatchPaths() []string {
	paths := append([]string{}, DefaultWatch...)
	if extra := os.Getenv("AUDIT_AGENT_EXTRA_WATCH"); extra != "" {
		paths = append(paths, extra)
	}
	sort.Strings(paths)
	out := paths[:0]
	var last string
	for _, p := range paths {
		if p == "" || p == last {
			continue
		}
		out = append(out, p)
		last = p
	}
	return out
}

func Collect(paths []string) ([]FileState, error) {
	out := make([]FileState, 0, len(paths))
	for _, path := range paths {
		st := FileState{Path: path}
		info, err := os.Stat(path)
		if err != nil {
			if os.IsNotExist(err) {
				out = append(out, st)
				continue
			}
			return nil, err
		}
		st.Exists = true
		st.Mode = uint32(info.Mode().Perm())
		st.Size = info.Size()
		st.ModTimeUnixNS = info.ModTime().UnixNano()
		if sys, ok := info.Sys().(*syscall.Stat_t); ok {
			st.UID = sys.Uid
			st.GID = sys.Gid
		}
		if info.Mode().IsRegular() {
			if sum, ok := hashFile(path); ok {
				st.SHA256 = sum
				st.HashAvailable = true
			}
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func hashFile(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}
