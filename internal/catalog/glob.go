package catalog

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/anchore/syft/syft/file"
	"github.com/bmatcuk/doublestar/v4"
)

type compiledGlob struct {
	pattern         string
	basename        string
	literalBasename []byte
	relPrefix       string
	best            map[string]string
}

func (r *diskResolver) FilesByGlob(patterns ...string) ([]file.Location, error) {
	hits := make([]file.Location, 0)
	seen := make(map[string]bool)
	var indexGlobs []*compiledGlob

	for _, pattern := range patterns {
		if !strings.ContainsAny(pattern, "*?[{\\") {
			if loc, ok := r.byPath(r.requestPath(pattern)); ok && !seen[string(loc.Reference().RealPath)] {
				hits = append(hits, loc)
				seen[string(loc.Reference().RealPath)] = true
			}
			continue
		}
		glob := r.requestGlob(pattern)
		if !doublestar.ValidatePattern(glob) {
			return nil, fmt.Errorf("glob %q: %w", pattern, doublestar.ErrBadPattern)
		}
		dir, suffix := doublestar.SplitPattern(glob)
		if filepath.IsAbs(filepath.FromSlash(dir)) && !strings.Contains(suffix, "/") && !strings.Contains(suffix, "**") {
			// A fixed directory with a basename glob is common in dpkg lookups.
			// Read just that directory in bounded chunks.
			best := make(map[string]string)
			add := r.makeAdder(seen, best)
			if rel, ok := r.relative(dir); ok {
				if err := r.globDirectory(rel, suffix, add); err != nil {
					return nil, err
				}
			}
			hits = append(hits, r.collectHits(seen, best)...)
			continue
		}
		cg := &compiledGlob{
			pattern: glob,
			best:    make(map[string]string),
		}
		if filepath.IsAbs(filepath.FromSlash(dir)) {
			if rel, ok := r.relative(dir); ok && rel != "." {
				cg.relPrefix = rel
			}
		}
		// Directory aliases never change a basename. Test that part first when
		// the glob requires it, before matching full paths or exploring aliases.
		if slash := strings.LastIndexByte(glob, '/'); slash >= 0 && doublestar.ValidatePattern(glob[:slash]) {
			tail := glob[slash+1:]
			if tail != "*" && tail != "**" && doublestar.ValidatePattern(tail) {
				cg.basename = tail
				if !strings.ContainsAny(tail, "*?[{\\") {
					cg.literalBasename = []byte(tail)
				}
			}
		}
		indexGlobs = append(indexGlobs, cg)
	}

	if len(indexGlobs) > 0 {
		err := r.readIndex(r.ctx, pathIndex, func(kind byte, pathBytes []byte) error {
			if kind == dirPath {
				return nil
			}
			var tailBytes []byte
			tailComputed := false
			var name string
			var resolvedReal string
			var resolvedOK bool
			resolvedChecked := false

			for _, cg := range indexGlobs {
				if cg.basename != "" {
					if !tailComputed {
						tailBytes = pathBytes[bytes.LastIndexByte(pathBytes, '/')+1:]
						tailComputed = true
					}
					if len(cg.literalBasename) > 0 {
						if !bytes.Equal(tailBytes, cg.literalBasename) {
							continue
						}
					} else if !doublestar.MatchUnvalidated(cg.basename, string(tailBytes)) {
						continue
					}
				}
				if name == "" {
					name = string(pathBytes)
				}
				if seen[r.native(name)] {
					continue
				}
				matchedDirect := false
				if cg.relPrefix == "" || hasDirPrefix(name, cg.relPrefix) {
					matchedDirect = doublestar.MatchUnvalidated(cg.pattern, r.native(name))
				}
				access := name
				if !matchedDirect {
					if len(r.dirLinks) == 0 {
						continue
					}
					access = r.bestAlias(name, func(alias string) bool {
						if cg.relPrefix != "" && !hasDirPrefix(alias, cg.relPrefix) {
							return false
						}
						if !doublestar.MatchUnvalidated(cg.pattern, r.native(alias)) {
							return false
						}
						_, info, err := r.resolve(alias, true)
						return err == nil && info.Mode().IsRegular()
					})
					if access == "" {
						continue
					}
				}
				real := name
				if kind == linkPath {
					if !resolvedChecked {
						resolvedChecked = true
						var info fs.FileInfo
						var err error
						resolvedReal, info, err = r.resolve(name, true)
						resolvedOK = err == nil && info.Mode().IsRegular()
					}
					if !resolvedOK {
						continue
					}
					real = resolvedReal
				}
				r.addHit(seen, cg.best, real, access)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		for _, cg := range indexGlobs {
			hits = append(hits, r.collectHits(seen, cg.best)...)
		}
	}
	return hits, nil
}

func hasDirPrefix(p, prefix string) bool {
	if !strings.HasPrefix(p, prefix) {
		return false
	}
	return len(p) == len(prefix) || p[len(prefix)] == '/'
}

func parentDir(p string) string {
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		return p[:i]
	}
	return "."
}

func (r *diskResolver) addHit(seen map[string]bool, best map[string]string, real, access string) {
	if seen[r.native(real)] || r.excluded(real) || r.excluded(access) {
		return
	}
	previous, found := best[real]
	if !found || access == real || (previous != real && access < previous) {
		best[real] = access
	}
}

func (r *diskResolver) makeAdder(seen map[string]bool, best map[string]string) func(string, string) {
	return func(real, access string) {
		r.addHit(seen, best, real, access)
	}
}

func (r *diskResolver) collectHits(seen map[string]bool, best map[string]string) []file.Location {
	if len(best) == 0 {
		return nil
	}
	hits := make([]file.Location, 0, len(best))
	for real, access := range best {
		if seen[r.native(real)] {
			continue
		}
		seen[r.native(real)] = true
		hits = append(hits, r.location(real, access))
	}
	sort.Slice(hits, func(i, j int) bool {
		a, b := hits[i], hits[j]
		aReal, bReal := a.RealPath == a.AccessPath, b.RealPath == b.AccessPath
		if aReal != bReal {
			return aReal
		}
		return a.AccessPath < b.AccessPath
	})
	return hits
}

func (r *diskResolver) globDirectory(dir, pattern string, add func(string, string)) error {
	realDir, info, err := r.resolve(dir, true)
	if err != nil || !info.IsDir() {
		return nil
	}
	f, err := r.fs.Open(realDir)
	if err != nil {
		return nil
	}
	defer closeReadOnce(f)
	for {
		if err := r.ctx.Err(); err != nil {
			return err
		}
		entries, err := f.ReadDir(256)
		for _, entry := range entries {
			if entry.IsDir() || !doublestar.MatchUnvalidated(pattern, entry.Name()) {
				continue
			}
			access := path.Join(dir, entry.Name())
			if dir == realDir && entry.Type().IsRegular() {
				add(access, access)
			} else if entry.Type().IsRegular() || entry.Type()&fs.ModeSymlink != 0 {
				resolved, info, err := r.resolve(access, true)
				if err == nil && info.Mode().IsRegular() {
					add(resolved, access)
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// Try directory symlinks to each ancestor. Track the directories on this route
// to bound self-referential links such as /usr/bin/X11 -> /usr/bin.
func (r *diskResolver) bestAlias(name string, matches func(string) bool) string {
	if len(r.dirLinks) == 0 {
		return ""
	}
	var best string
	var search func(string, []string)
	search = func(current string, visited []string) {
		if len(visited) == maxLinks {
			return
		}
		for dir := parentDir(current); ; dir = parentDir(dir) {
			links := r.dirLinks[dir]
			if len(links) != 0 && !slices.Contains(visited, dir) {
				remainder := current
				if dir != "." {
					remainder = current[len(dir)+1:]
				}
				for _, link := range links {
					alternate := link + "/" + remainder
					if r.excluded(alternate) {
						continue
					}
					if matches(alternate) {
						if best == "" || alternate < best {
							best = alternate
						}
					} else {
						search(alternate, append(visited, dir))
					}
				}
			}
			if dir == "." {
				break
			}
		}
	}
	search(name, nil)
	return best
}
