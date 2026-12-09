package catalog

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"
)

func normalizeExcludes(paths []string) (map[string]bool, error) {
	excludes := make(map[string]bool, len(paths))
	for _, name := range paths {
		if name == "" {
			continue
		}
		name = filepath.ToSlash(name)
		descendantsOnly := false
		if strings.HasPrefix(name, "./") {
			name, descendantsOnly = strings.CutSuffix(name, "/**")
		}
		rel := path.Clean(strings.TrimLeft(name, "/"))
		if rel == ".." || strings.HasPrefix(rel, "../") {
			return nil, fmt.Errorf("exclude path %q escapes catalog root", name)
		}
		excludes[rel] = excludes[rel] || !descendantsOnly
	}
	return excludes, nil
}

func (r *diskResolver) excluded(rel string) bool {
	if len(r.excludes) == 0 {
		return false
	}
	for current := rel; ; current = path.Dir(current) {
		if excludeSelf, ok := r.excludes[current]; ok && (excludeSelf || current != rel) {
			return true
		}
		if current == "." {
			return false
		}
	}
}
