package catalog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"

	stereofile "github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/syft/syft/file"
)

type diskResolver struct {
	ctx      context.Context
	root     string
	base     string
	fs       *os.Root
	tmp      string
	excludes map[string]bool

	// Only directory symlinks need a reverse index. Regular files, directories
	// and file symlinks are read from disk on demand.
	dirLinks         map[string][]string
	virtualLinks     map[string]virtualSymlink
	hasKernelModules bool
}

var _ file.Resolver = (*diskResolver)(nil)

const maxLinks = 100

func (r *diskResolver) native(rel string) string {
	if rel == "." {
		return r.root
	}
	return strings.TrimSuffix(r.root, "/") + "/" + rel
}

func (r *diskResolver) relative(native string) (string, bool) {
	if r.isIndexPath(native) {
		return "", false
	}
	if native == r.root {
		return ".", true
	}
	return strings.CutPrefix(native, strings.TrimSuffix(r.root, "/")+"/")
}

func (r *diskResolver) isIndexPath(native string) bool {
	return native == r.tmp || strings.HasPrefix(native, r.tmp+"/")
}

func (r *diskResolver) responsePath(relative string) string {
	native := r.native(relative)
	if native == r.base {
		return "/"
	}
	if suffix, ok := strings.CutPrefix(native, strings.TrimSuffix(r.base, "/")+"/"); ok {
		return "/" + suffix
	}
	return native
}

func (r *diskResolver) requestPath(userPath string) string {
	if path.IsAbs(userPath) {
		return path.Join(r.base, path.Clean(userPath))
	}
	return path.Join(r.root, userPath)
}

var escapeGlobRoot = strings.NewReplacer(
	"\\", "\\\\", "*", "\\*", "?", "\\?", "[", "\\[", "{", "\\{",
)

func (r *diskResolver) requestGlob(pattern string) string {
	prefix, rest, hasStar := strings.Cut(pattern, "*")
	var glob string
	if !hasStar {
		glob = r.requestPath(pattern)
	} else if prefix == "" {
		return pattern
	} else {
		// Syft's ChrootContext anchors the literal prefix at the scan root.
		glob = path.Join(r.root, prefix)
		if strings.HasSuffix(prefix, "/") {
			glob = strings.TrimSuffix(glob, "/") + "/"
		}
		glob += "*" + rest
	}
	rootPrefix := strings.TrimSuffix(r.root, "/") + "/"
	if suffix, ok := strings.CutPrefix(glob, rootPrefix); ok {
		return escapeGlobRoot.Replace(rootPrefix) + suffix
	}
	return glob
}

func (r *diskResolver) linkDestination(link, target string) string {
	if path.IsAbs(target) {
		return path.Join(r.base, path.Clean(target))
	}
	return path.Join(path.Dir(r.native(link)), target)
}

type virtualSymlink struct {
	fs.FileInfo
	name, target string
}

func (l virtualSymlink) Name() string      { return l.name }
func (l virtualSymlink) Mode() fs.FileMode { return fs.ModeSymlink | 0o777 }
func (l virtualSymlink) IsDir() bool       { return false }
func (l virtualSymlink) Size() int64       { return int64(len(l.target)) }

func (r *diskResolver) lstat(rel string) (fs.FileInfo, error) {
	info, err := r.fs.Lstat(rel)
	if errors.Is(err, fs.ErrNotExist) {
		if link, ok := r.virtualLinks[rel]; ok {
			return link, nil
		}
	}
	return info, err
}

func (r *diskResolver) readlink(rel string, info fs.FileInfo) (string, error) {
	if link, ok := info.(virtualSymlink); ok {
		return link.target, nil
	}
	return r.fs.Readlink(rel)
}

// Resolve absolute links in the scan's base namespace. os.Root also checks
// containment on every filesystem operation, including the final open.
func (r *diskResolver) resolve(rel string, followLeaf bool) (string, fs.FileInfo, error) {
	remaining, current, followed := rel, ".", 0
	for {
		if current == "." && r.excluded(remaining) {
			return "", nil, fs.ErrNotExist
		}
		part, rest, more := strings.Cut(remaining, "/")
		current = path.Join(current, part)
		info, err := r.lstat(current)
		if err != nil {
			return "", nil, err
		}
		if info.Mode()&fs.ModeSymlink != 0 && (more || followLeaf) {
			followed++
			if followed > maxLinks {
				return "", nil, syscall.ELOOP
			}
			target, err := r.readlink(current, info)
			if err != nil {
				return "", nil, err
			}
			destination := r.linkDestination(current, target)
			if _, inside := r.relative(destination); !inside {
				return "", nil, fs.ErrNotExist
			}
			next := path.Join(destination, rest)
			var inside bool
			remaining, inside = r.relative(next)
			if !inside {
				return "", nil, fs.ErrNotExist
			}
			current = "."
			continue
		}
		if !more {
			return current, info, nil
		}
		if !info.IsDir() {
			return "", nil, syscall.ENOTDIR
		}
		remaining = rest
	}
}

func (r *diskResolver) location(real, access string) file.Location {
	// Syft's package and relationship IDs use the location coordinates.
	ref := stereofile.NewFileReference(stereofile.Path(r.native(real)))
	return file.NewVirtualLocationFromDirectory(r.responsePath(real), r.responsePath(access), *ref)
}

func (r *diskResolver) HasPath(name string) bool {
	rel, ok := r.relative(r.requestPath(name))
	if !ok {
		return false
	}
	_, info, err := r.resolve(rel, false)
	return err == nil && (info.IsDir() || info.Mode().IsRegular() || info.Mode()&fs.ModeSymlink != 0)
}

func (r *diskResolver) byPath(native string) (file.Location, bool) {
	access, ok := r.relative(native)
	if !ok {
		return file.Location{}, false
	}
	return r.fileByRelativePath(access)
}

func (r *diskResolver) fileByRelativePath(access string) (file.Location, bool) {
	real, info, err := r.resolve(access, true)
	if err != nil || !info.Mode().IsRegular() {
		return file.Location{}, false
	}
	return r.location(real, access), true
}

func (r *diskResolver) FilesByPath(paths ...string) ([]file.Location, error) {
	matches := make([]file.Location, 0)
	for _, name := range paths {
		if loc, ok := r.byPath(r.requestPath(name)); ok {
			matches = append(matches, loc)
		}
	}
	return matches, nil
}

func (r *diskResolver) RelativeFileByPath(_ file.Location, name string) *file.Location {
	loc, ok := r.byPath(r.requestPath(name))
	if !ok {
		return nil
	}
	return &loc
}

func (r *diskResolver) AllLocations(ctx context.Context) <-chan file.Location {
	locations := make(chan file.Location)
	go func() {
		defer close(locations)
		// The Resolver API exposes cancellation but has no error channel.
		_ = r.readIndex(ctx, pathIndex, func(_ byte, pathBytes []byte) error {
			name := string(pathBytes)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case locations <- r.location(name, name):
				return nil
			}
		})
	}()
	return locations
}

func (r *diskResolver) locationPath(loc file.Location) (string, error) {
	native := string(loc.Reference().RealPath)
	if native == "" && loc.RealPath != "" && loc.FileSystemID == "" {
		native = r.requestPath(loc.RealPath)
	}
	if rel, ok := r.relative(native); ok && path.Clean(rel) == rel && !r.excluded(rel) {
		return rel, nil
	}
	return "", fmt.Errorf("location %s: %w", loc, fs.ErrNotExist)
}

func (r *diskResolver) openRegular(rel string) (*os.File, error) {
	f, err := r.fs.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && info.Mode().IsRegular() {
		return f, nil
	}
	f.Close()
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("cannot read contents of non-regular file %q", r.native(rel))
}

func (r *diskResolver) FileContentsByLocation(loc file.Location) (io.ReadCloser, error) {
	rel, err := r.locationPath(loc)
	if err != nil {
		return nil, err
	}
	real, info, err := r.resolve(rel, true)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("cannot read contents of non-regular file %q", r.native(real))
	}
	f, err := r.openRegular(real)
	if err != nil {
		return nil, err
	}
	return readOnceFile{f}, nil
}

func (r *diskResolver) FileMetadataByLocation(loc file.Location) (file.Metadata, error) {
	rel, err := r.locationPath(loc)
	if err != nil {
		return file.Metadata{}, err
	}
	real, info, err := r.resolve(rel, false)
	if err != nil {
		return file.Metadata{}, err
	}
	uid, gid := ownerIDs(info)
	meta := file.Metadata{
		FileInfo: info,
		Path:     r.native(real),
		Type:     stereofile.TypeFromMode(info.Mode()),
		UserID:   uid,
		GroupID:  gid,
	}
	switch meta.Type {
	case stereofile.TypeSymLink:
		target, err := r.readlink(real, info)
		if err != nil {
			return file.Metadata{}, err
		}
		meta.LinkDestination = r.linkDestination(real, target)
	case stereofile.TypeRegular:
		if info.Size() != 0 {
			var buffer [mimeReadLimit]byte
			meta.MIMEType = r.sniffMIME(real, &buffer)
		}
	}
	return meta, nil
}
