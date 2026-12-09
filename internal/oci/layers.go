package oci

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

type layerExtractor struct {
	root      *os.Root
	bytesLeft int64
	filesLeft int
}

func (e *layerExtractor) extract(ctx context.Context, layer v1.Layer, diffID v1.Hash) error {
	// Whiteouts affect the lower filesystem regardless of where the tar puts
	// them. Two streaming passes avoid buffering layer contents or paths.
	tarLimit := e.tarLimit()
	inspection := *e
	if err := inspection.readLayer(ctx, layer, diffID, tarLimit, true); err != nil {
		return err
	}
	return e.readLayer(ctx, layer, diffID, tarLimit, false)
}

func (e *layerExtractor) tarLimit() int64 {
	// Account for headers, PAX records, padding and end markers in addition
	// to file contents. Bound decoded bytes even when no files are extracted.
	const overhead = 1 << 20
	if e.bytesLeft >= math.MaxInt64-overhead || int64(e.filesLeft) > (math.MaxInt64-overhead-e.bytesLeft)/4096 {
		return math.MaxInt64
	}
	return e.bytesLeft + int64(e.filesLeft)*4096 + overhead
}

func (e *layerExtractor) readLayer(ctx context.Context, layer v1.Layer, diffID v1.Hash, tarLimit int64, whiteouts bool) (err error) {
	hash, err := v1.Hasher(diffID.Algorithm)
	if err != nil {
		return fmt.Errorf("invalid layer diff ID: %w", err)
	}
	body, err := layer.Uncompressed()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, body.Close()) }()

	stream := &io.LimitedReader{R: io.TeeReader(ctxReader{ctx, body}, hash), N: tarLimit}
	reader := tar.NewReader(stream)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name, err := archivePath(header.Name)
		if err != nil {
			return err
		}
		if err := e.countEntry(header); err != nil {
			return err
		}
		base := path.Base(name)
		if strings.HasPrefix(base, ".wh.") {
			if header.Typeflag != tar.TypeReg || header.Size != 0 {
				return fmt.Errorf("invalid OCI whiteout %q", name)
			}
			if whiteouts {
				if err := e.whiteout(ctx, path.Dir(name), base); err != nil {
					return fmt.Errorf("apply whiteout %q: %w", name, err)
				}
			}
			continue
		}
		if err := checkEntry(name, header); err != nil {
			return err
		}
		if !whiteouts {
			if err := e.writeEntry(name, header, reader); err != nil {
				return fmt.Errorf("extract %q: %w", name, err)
			}
		}
	}
	// The tar EOF precedes the end of the layer. Drain for transport and
	// decompressor errors and compare the uncompressed digest to the config.
	if _, err := io.Copy(io.Discard, stream); err != nil {
		return err
	}
	if stream.N == 0 {
		return errors.New("image layer exceeds decoded tar size limit")
	}
	if actual := fmt.Sprintf("%x", hash.Sum(nil)); actual != diffID.Hex {
		return fmt.Errorf("layer diff ID mismatch: expected %s, got %s:%s", diffID, diffID.Algorithm, actual)
	}
	return ctx.Err()
}

const allocBlockBytes int64 = 4096

func allocatedBytes(header *tar.Header) (int64, error) {
	if header.Size < 0 {
		return 0, errors.New("image exceeds maximum extracted bytes")
	}
	if header.Typeflag != tar.TypeReg || header.Size == 0 {
		return allocBlockBytes, nil
	}
	if header.Size > (1<<63-1)-allocBlockBytes {
		return 0, errors.New("image exceeds maximum extracted bytes")
	}
	return ((header.Size + allocBlockBytes - 1) / allocBlockBytes) * allocBlockBytes, nil
}

func (e *layerExtractor) countEntry(header *tar.Header) error {
	if e.filesLeft == 0 {
		return errors.New("image exceeds maximum file count")
	}
	e.filesLeft--
	charge, err := allocatedBytes(header)
	if err != nil || charge > e.bytesLeft {
		return errors.New("image exceeds maximum extracted bytes")
	}
	e.bytesLeft -= charge
	return nil
}

func archivePath(name string) (string, error) {
	if name == "" || path.IsAbs(name) || filepath.VolumeName(name) != "" || strings.ContainsAny(name, "\\\x00") ||
		strings.Contains("/"+name+"/", "/../") {
		return "", fmt.Errorf("unsafe tar path %q", name)
	}
	return path.Clean(name), nil
}

func checkEntry(name string, header *tar.Header) error {
	if name == "." && header.Typeflag != tar.TypeDir {
		return fmt.Errorf("invalid root tar entry %q", header.Name)
	}
	switch header.Typeflag {
	case tar.TypeReg, tar.TypeDir:
		return nil
	case tar.TypeSymlink:
		_, err := symlinkTarget(name, header.Linkname)
		return err
	case tar.TypeLink:
		_, err := archivePath(header.Linkname)
		return err
	default:
		return fmt.Errorf("unsupported tar entry type %q for %q", header.Typeflag, name)
	}
}

func symlinkTarget(name, target string) (string, error) {
	if target == "" || filepath.VolumeName(target) != "" || strings.ContainsAny(target, "\\\x00") {
		return "", fmt.Errorf("unsafe symlink target %q", target)
	}
	parent := path.Dir(name)
	resolved := path.Join(parent, target)
	if path.IsAbs(target) {
		// Container-absolute links must resolve inside the extracted root
		// when inspected from the host.
		resolved = strings.TrimPrefix(path.Clean(target), "/")
		if resolved == "" {
			resolved = "."
		}
	}
	if resolved == ".." || strings.HasPrefix(resolved, "../") {
		return "", fmt.Errorf("symlink %q escapes extraction root", name)
	}
	return filepath.Rel(parent, resolved)
}

// walkDirectories rejects symlink parents and optionally creates missing ones.
func (e *layerExtractor) walkDirectories(name string, create bool) error {
	if name == "." {
		return nil
	}
	var prefix string
	for component := range strings.SplitSeq(name, "/") {
		prefix = path.Join(prefix, component)
		info, err := e.root.Lstat(prefix)
		if errors.Is(err, os.ErrNotExist) && create {
			if e.filesLeft == 0 {
				return errors.New("image exceeds maximum file count")
			}
			if allocBlockBytes > e.bytesLeft {
				return errors.New("image exceeds maximum extracted bytes")
			}
			e.filesLeft--
			e.bytesLeft -= allocBlockBytes
			if err := e.root.Mkdir(prefix, 0o755); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink ancestor %q", prefix)
		}
		if !info.IsDir() {
			if !create {
				return os.ErrNotExist
			}
			return fmt.Errorf("non-directory ancestor %q", prefix)
		}
	}
	return nil
}

func (e *layerExtractor) whiteout(ctx context.Context, dir, base string) error {
	target := strings.TrimPrefix(base, ".wh.")
	if target == "" || target == "." || target == ".." {
		return errors.New("invalid OCI whiteout target")
	}
	if err := e.walkDirectories(dir, false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if base != ".wh..wh..opq" {
		return e.root.RemoveAll(path.Join(dir, target))
	}

	directory, err := e.root.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		names, err := directory.Readdirnames(128)
		for _, name := range names {
			if removeErr := e.root.RemoveAll(path.Join(dir, name)); removeErr != nil {
				return removeErr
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

func (e *layerExtractor) writeEntry(name string, header *tar.Header, reader io.Reader) error {
	if err := e.walkDirectories(path.Dir(name), true); err != nil {
		return err
	}
	mode := os.FileMode(header.Mode).Perm()
	if header.Typeflag == tar.TypeDir {
		return e.writeDirectory(name, mode)
	}

	if header.Typeflag == tar.TypeLink {
		target, _ := archivePath(header.Linkname)
		if target == name {
			return errors.New("hardlink points to itself")
		}
		if err := e.walkDirectories(path.Dir(target), false); err != nil {
			return err
		}
		info, err := e.root.Lstat(target)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("hardlink target %q is not a regular file", target)
		}
		if err := e.root.RemoveAll(name); err != nil {
			return err
		}
		return e.root.Link(target, name)
	}

	if err := e.root.RemoveAll(name); err != nil {
		return err
	}
	switch header.Typeflag {
	case tar.TypeReg:
		file, err := e.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(file, reader)
		dropPages(file)
		return errors.Join(copyErr, file.Close())
	case tar.TypeSymlink:
		target, _ := symlinkTarget(name, header.Linkname)
		if _, err := e.root.Stat(path.Join(path.Dir(name), target)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("resolve symlink target: %w", err)
		}
		return e.root.Symlink(target, name)
	default:
		return errors.New("unexpected tar entry type")
	}
}

func (e *layerExtractor) writeDirectory(name string, mode os.FileMode) error {
	mode |= 0o700
	info, err := e.root.Lstat(name)
	if err == nil && info.IsDir() {
		return e.root.Chmod(name, mode)
	}
	if err == nil {
		if err := e.root.RemoveAll(name); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := e.root.Mkdir(name, mode); err != nil {
		return err
	}
	return e.root.Chmod(name, mode)
}

type ctxReader struct {
	ctx context.Context
	io.Reader
}

func (r ctxReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}
