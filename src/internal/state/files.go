package state

import (
	"audit-agent/internal/collectors/files"
	"sort"
)

type FileChangeType string

const (
	FileCreated           FileChangeType = "FILE_CREATED"
	FileDeleted           FileChangeType = "FILE_DELETED"
	FileChanged           FileChangeType = "FILE_CHANGED"
	FileOwnerChanged      FileChangeType = "FILE_OWNER_CHANGED"
	FilePermissionChanged FileChangeType = "FILE_PERMISSION_CHANGED"
	FileHashChanged       FileChangeType = "FILE_HASH_CHANGED"
)

type FileChange struct {
	Type     FileChangeType
	Previous *files.FileState
	Current  *files.FileState
}

func DiffFiles(previous, current []files.FileState) []FileChange {
	prev := map[string]files.FileState{}
	curr := map[string]files.FileState{}
	for _, f := range previous {
		prev[f.Path] = f
	}
	for _, f := range current {
		curr[f.Path] = f
	}
	paths := map[string]struct{}{}
	for p := range prev {
		paths[p] = struct{}{}
	}
	for p := range curr {
		paths[p] = struct{}{}
	}

	var out []FileChange
	for path := range paths {
		p, pok := prev[path]
		c, cok := curr[path]
		if !pok {
			p = files.FileState{Path: path}
		}
		if !cok {
			c = files.FileState{Path: path}
		}
		pp, cc := p, c
		switch {
		case !p.Exists && c.Exists:
			out = append(out, FileChange{Type: FileCreated, Previous: &pp, Current: &cc})
			continue
		case p.Exists && !c.Exists:
			out = append(out, FileChange{Type: FileDeleted, Previous: &pp, Current: &cc})
			continue
		case !p.Exists && !c.Exists:
			continue
		}
		if p.UID != c.UID || p.GID != c.GID {
			out = append(out, FileChange{Type: FileOwnerChanged, Previous: &pp, Current: &cc})
		}
		if p.Mode != c.Mode {
			out = append(out, FileChange{Type: FilePermissionChanged, Previous: &pp, Current: &cc})
		}
		// /etc/passwd and /etc/group already have semantic collectors. Keep their
		// metadata protections above, but suppress duplicate generic content events.
		semanticSource := path == "/etc/passwd" || path == "/etc/group"
		if !semanticSource {
			if p.HashAvailable && c.HashAvailable && p.SHA256 != c.SHA256 {
				out = append(out, FileChange{Type: FileHashChanged, Previous: &pp, Current: &cc})
			} else if p.Size != c.Size || p.ModTimeUnixNS != c.ModTimeUnixNS {
				out = append(out, FileChange{Type: FileChanged, Previous: &pp, Current: &cc})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Current.Path, out[j].Current.Path
		if a == "" {
			a = out[i].Previous.Path
		}
		if b == "" {
			b = out[j].Previous.Path
		}
		if a == b {
			return out[i].Type < out[j].Type
		}
		return a < b
	})
	return out
}
