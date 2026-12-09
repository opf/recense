package agent

import (
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/opf/recense/internal/protocol"
)

const (
	defaultImageCacheBytes = 256 << 20
	cachePackages          = "packages.jsonl.gz"
	cacheFindings          = "findings.jsonl.gz"
	cacheSummary           = "summary.json"
	cacheStagingPrefix     = ".staging-"
)

var errImageCacheLimit = errors.New("image scan exceeds cache capacity")

type imageCache struct {
	dir   string
	limit int64
	lock  *os.File
}

func openImageCache(cacheDir string, limit int64) (*imageCache, error) {
	dir := filepath.Join(cacheDir, "image-cache")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	lock, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	// A second daemon can keep scanning without the cache. An OS lock also lets
	// us remove interrupted staging directories safely on the next collection.
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, err
	}
	cache := &imageCache{dir: dir, limit: limit, lock: lock}
	if err := cache.prune(); err != nil {
		lock.Close()
		return nil, err
	}
	return cache, nil
}

func imageDigest(ref string) string {
	if _, digest, ok := strings.Cut(ref, "@"); ok {
		return digest
	}
	return ref
}

func scannerIdentity(version string) string {
	return fmt.Sprintf("v1:recense=%s:syft=%s:grype=%s", cmp.Or(version, "dev"), protocol.SyftVersion, protocol.ScannerVersion)
}

func imageCacheKey(digest, platform, dbDigest, scanner string) string {
	hash := sha256.Sum256([]byte(digest + "\x00" + platform + "\x00" + dbDigest + "\x00" + scanner))
	return hex.EncodeToString(hash[:])
}

func isImageCacheKey(name string) bool {
	if len(name) != sha256.Size*2 {
		return false
	}
	var hash [sha256.Size]byte
	_, err := hex.Decode(hash[:], []byte(name))
	return err == nil
}

func (c *imageCache) lookup(key string) (string, *protocol.ScanSummary, error) {
	path := filepath.Join(c.dir, key)
	if alias, err := os.Readlink(path); err == nil {
		if !isImageCacheKey(alias) {
			return path, nil, errors.New("invalid image cache alias")
		}
		path = filepath.Join(c.dir, alias)
	}
	file, err := os.Open(filepath.Join(path, cacheSummary))
	if errors.Is(err, os.ErrNotExist) {
		return path, nil, nil
	}
	if err != nil {
		return path, nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxWorkerLine+1))
	if err != nil {
		return path, nil, err
	}
	var summary protocol.ScanSummary
	if len(data) > maxWorkerLine || json.Unmarshal(data, &summary) != nil ||
		summary.Image == nil || summary.Image.VerifiedDigest == "" {
		return path, nil, errors.New("invalid cached scan summary")
	}
	now := time.Now()
	if err := os.Chtimes(path, now, now); err != nil {
		return path, nil, err
	}
	return path, &summary, nil
}

func (c *imageCache) remove(path string) error {
	if err := os.RemoveAll(path); err != nil {
		return err
	}
	return c.prune()
}

func replayCacheFile(ctx context.Context, path string, consume func([]byte) error) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() {
		dropPageCache(file)
		_ = file.Close()
	}()
	r, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer r.Close()
	return readLines(ctx, r, consume)
}

type cacheWrite struct {
	dir                string
	packages, findings cacheStream
	remaining          int64
}

func (c *imageCache) begin() (*cacheWrite, error) {
	dir, err := os.MkdirTemp(c.dir, cacheStagingPrefix)
	if err != nil {
		return nil, err
	}
	w := &cacheWrite{dir: dir, remaining: c.limit}
	if err := w.packages.open(filepath.Join(dir, cachePackages), &w.remaining); err != nil {
		w.discard()
		return nil, err
	}
	if err := w.findings.open(filepath.Join(dir, cacheFindings), &w.remaining); err != nil {
		w.discard()
		return nil, err
	}
	return w, nil
}

func (w *cacheWrite) discard() {
	for _, stream := range []*cacheStream{&w.packages, &w.findings} {
		if stream.file != nil {
			stream.file.Close()
		}
	}
	os.RemoveAll(w.dir)
}

type cacheStream struct {
	file      *os.File
	gzip      *gzip.Writer
	remaining *int64
}

func (s *cacheStream) open(path string, remaining *int64) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	s.file, s.remaining = file, remaining
	s.gzip, _ = gzip.NewWriterLevel(s, gzip.BestSpeed)
	return nil
}

// Write bounds the combined compressed streams, including their trailers.
func (s *cacheStream) Write(data []byte) (int, error) {
	if int64(len(data)) > *s.remaining {
		return 0, errImageCacheLimit
	}
	n, err := s.file.Write(data)
	*s.remaining -= int64(n)
	return n, err
}

func (s *cacheStream) line(line []byte) error {
	if _, err := s.gzip.Write(line); err != nil {
		return err
	}
	_, err := s.gzip.Write([]byte{'\n'})
	return err
}

func (s *cacheStream) finish() error {
	if err := s.gzip.Close(); err != nil {
		return err
	}
	if err := s.file.Sync(); err != nil {
		return err
	}
	dropPageCache(s.file)
	return s.file.Close()
}

func (c *imageCache) commit(w *cacheWrite, requestedKey, verifiedKey string, summary *protocol.ScanSummary) error {
	if err := errors.Join(w.packages.finish(), w.findings.finish()); err != nil {
		return err
	}
	// Keep provenance for cache validation without persisting advisory source URLs.
	stored := *summary
	stored.DB.From = ""
	stored.DB.RefreshError = ""
	data, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	if int64(len(data)) > w.remaining {
		return errImageCacheLimit
	}
	file, err := os.OpenFile(filepath.Join(w.dir, cacheSummary), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err := errors.Join(err, file.Sync()); err != nil {
		_ = file.Close()
		return err
	}
	dropPageCache(file)
	if err := file.Close(); err != nil {
		return err
	}
	dir, err := os.Open(w.dir)
	if err != nil {
		return err
	}
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		return err
	}
	destination := filepath.Join(c.dir, verifiedKey)
	if _, err := os.Stat(destination); errors.Is(err, os.ErrNotExist) {
		if err := os.Rename(w.dir, destination); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	now := time.Now()
	touchErr := os.Chtimes(destination, now, now)
	var aliasErr error
	if requestedKey != verifiedKey {
		aliasErr = os.Symlink(verifiedKey, filepath.Join(c.dir, requestedKey))
		if errors.Is(aliasErr, os.ErrExist) {
			aliasErr = nil
		}
	}
	return errors.Join(touchErr, aliasErr, c.prune(), c.lock.Sync())
}

func (c *imageCache) prune() error {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return err
	}
	type entry struct {
		path    string
		used    time.Time
		size    int64
		aliases []string
	}
	dirs := make(map[string]*entry)
	var aliases []os.DirEntry
	for _, item := range entries {
		path := filepath.Join(c.dir, item.Name())
		switch {
		case strings.HasPrefix(item.Name(), cacheStagingPrefix):
			if err := os.RemoveAll(path); err != nil {
				return err
			}
		case !isImageCacheKey(item.Name()):
			continue
		case item.Type()&os.ModeSymlink != 0:
			aliases = append(aliases, item)
		case item.IsDir():
			info, err := item.Info()
			if err != nil {
				return err
			}
			e := &entry{path: path, used: info.ModTime()}
			for _, name := range []string{cachePackages, cacheFindings, cacheSummary} {
				file, err := os.Stat(filepath.Join(path, name))
				if err != nil {
					if !errors.Is(err, os.ErrNotExist) {
						return err
					}
					if err := os.RemoveAll(path); err != nil {
						return err
					}
					e = nil
					break
				}
				e.size += file.Size()
			}
			if e != nil {
				dirs[item.Name()] = e
			}
		}
	}
	for _, alias := range aliases {
		path := filepath.Join(c.dir, alias.Name())
		key, err := os.Readlink(path)
		if err != nil {
			return err
		}
		if e := dirs[key]; e != nil {
			info, err := alias.Info()
			if err != nil {
				return err
			}
			e.size += info.Size()
			e.aliases = append(e.aliases, path)
		} else if err := os.Remove(path); err != nil {
			return err
		}
	}
	var total int64
	var ordered []*entry
	for _, e := range dirs {
		total += e.size
		ordered = append(ordered, e)
	}
	if total <= c.limit {
		return nil
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].used.Equal(ordered[j].used) {
			return ordered[i].path < ordered[j].path
		}
		return ordered[i].used.Before(ordered[j].used)
	})
	for _, e := range ordered {
		if total <= c.limit {
			break
		}
		if err := os.RemoveAll(e.path); err != nil {
			return err
		}
		for _, path := range e.aliases {
			if err := os.Remove(path); err != nil {
				return err
			}
		}
		total -= e.size
	}
	return nil
}
