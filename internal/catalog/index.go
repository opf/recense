package catalog

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	regularPath = 'f'
	dirPath     = 'd'
	linkPath    = 'l'

	pathIndex       = "paths"
	mimeIndex       = "mime"
	indexBufferSize = 64 << 10
)

func (r *diskResolver) buildIndexes() (err error) {
	paths, err := os.Create(filepath.Join(r.tmp, pathIndex))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeWrittenFile(paths)) }()
	mimes, err := os.Create(filepath.Join(r.tmp, mimeIndex))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeWrittenFile(mimes)) }()

	pathWriter := bufio.NewWriterSize(&flushingFileWriter{file: paths}, indexBufferSize)
	mimeWriter := bufio.NewWriterSize(&flushingFileWriter{file: mimes}, indexBufferSize)

	// Scoped host mounts omit the root symlinks used by merged-/usr systems.
	r.virtualLinks = make(map[string]virtualSymlink)
	for _, alias := range []string{"bin", "sbin", "lib", "lib64"} {
		if _, err := r.fs.Lstat(alias); !errors.Is(err, os.ErrNotExist) || r.excluded(alias) {
			continue
		}
		target := "usr/" + alias
		if info, err := r.fs.Stat(target); err == nil && info.IsDir() {
			r.virtualLinks[alias] = virtualSymlink{FileInfo: info, name: alias, target: target}
			r.dirLinks[target] = append(r.dirLinks[target], alias)
			if err := writeRecord(pathWriter, linkPath, alias); err != nil {
				return err
			}
		}
	}

	var sniffBuffer [mimeReadLimit]byte
	err = fs.WalkDir(r.fs.FS(), ".", func(rel string, entry fs.DirEntry, walkErr error) error {
		if err := r.ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			if rel == "." {
				return walkErr
			}
			return nil // Like Syft, keep scanning if a path disappeared or is inaccessible.
		}
		if r.isIndexPath(r.native(rel)) || r.excluded(rel) {
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		switch {
		case entry.IsDir():
			if err := writeRecord(pathWriter, dirPath, rel); err != nil {
				return err
			}
			if _, excludedDescendants := r.excludes[rel]; excludedDescendants {
				return fs.SkipDir
			}
		case entry.Type()&fs.ModeSymlink != 0:
			if real, info, err := r.resolve(rel, true); err == nil && info.IsDir() {
				r.dirLinks[real] = append(r.dirLinks[real], rel)
			}
			return writeRecord(pathWriter, linkPath, rel)
		case entry.Type().IsRegular():
			if err := writeRecord(pathWriter, regularPath, rel); err != nil {
				return err
			}
			if !r.hasKernelModules && isKernelModulePath(rel) {
				r.hasKernelModules = true
			}
			if info, err := entry.Info(); err == nil && info.Size() > 0 {
				if code := r.sniffIndexedMIME(rel, &sniffBuffer); code != 0 {
					return writeRecord(mimeWriter, code, rel)
				}
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("build path indexes: %w", err)
	}
	return errors.Join(pathWriter.Flush(), mimeWriter.Flush())
}

// Paths may contain newlines. Each record is one kind/type byte, a relative
// path and a NUL delimiter, which cannot occur in a filesystem path.
func writeRecord(w *bufio.Writer, code byte, name string) error {
	if err := w.WriteByte(code); err != nil {
		return err
	}
	if _, err := w.WriteString(name); err != nil {
		return err
	}
	if err := w.WriteByte(0); err != nil {
		return err
	}
	return nil
}

func isKernelModulePath(p string) bool {
	if !strings.Contains(p, "lib/modules/") {
		return false
	}
	return strings.HasSuffix(p, ".ko") ||
		strings.HasSuffix(p, ".ko.gz") ||
		strings.HasSuffix(p, ".ko.xz") ||
		strings.HasSuffix(p, ".ko.zst")
}

// The path slice passed to visit is valid until the next index read.
func (r *diskResolver) readIndex(ctx context.Context, index string, visit func(byte, []byte) error) (err error) {
	f, err := os.Open(filepath.Join(r.tmp, index))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeReadOnce(f)) }()

	reader := bufio.NewReaderSize(f, indexBufferSize)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		record, err := reader.ReadSlice(0)
		if errors.Is(err, io.EOF) && len(record) == 0 {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read %s index: %w", index, err)
		}
		if len(record) < 3 {
			return fmt.Errorf("read %s index: invalid path record", index)
		}
		if err := visit(record[0], record[1:len(record)-1]); err != nil {
			return err
		}
	}
}
