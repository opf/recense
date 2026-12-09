package vulndb

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/OneOfOne/xxhash"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/klauspost/compress/zstd"
)

const (
	maxArchiveBytes = 8 << 30
	adviceInterval  = 4 << 20
)

func download(ctx context.Context, client *http.Client, source *url.URL, checksum, dir string) error {
	resp, err := request(ctx, client, source.String())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Grype archive HTTP status %d", resp.StatusCode)
	}
	compressed := sha256.New()
	body := io.TeeReader(resp.Body, compressed)
	decoder, err := zstd.NewReader(body,
		zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxWindow(128<<20))
	if err != nil {
		return err
	}
	defer decoder.Close()

	stream := &io.LimitedReader{R: decoder, N: maxArchiveBytes + 1}
	if err := extractDB(ctx, stream, dir); err != nil {
		return err
	}
	// A tar end marker can arrive before the zstd frame and HTTP body end.
	if _, err := io.Copy(io.Discard, stream); err != nil {
		return fmt.Errorf("finish Grype archive decompression: %w", err)
	}
	if stream.N == 0 {
		return errors.New("Grype archive exceeds uncompressed size limit")
	}
	if _, err := io.Copy(io.Discard, body); err != nil {
		return fmt.Errorf("finish Grype archive download: %w", err)
	}
	if actual := fmt.Sprintf("sha256:%x", compressed.Sum(nil)); actual != checksum {
		return fmt.Errorf("Grype archive checksum mismatch: got %s, expected %s", actual, checksum)
	}
	return ctx.Err()
}

func extractDB(ctx context.Context, stream *io.LimitedReader, dir string) error {
	reader := tar.NewReader(stream)
	found := false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read Grype archive: %w", err)
		}
		if header.Typeflag == tar.TypeDir {
			if path.IsAbs(header.Name) || strings.Contains(header.Name, "\\") || hasParentSegment(header.Name) {
				return fmt.Errorf("unsafe Grype archive entry %q", header.Name)
			}
			continue
		}
		if header.Typeflag != tar.TypeReg || path.IsAbs(header.Name) ||
			strings.Contains(header.Name, "\\") || hasParentSegment(header.Name) {
			return fmt.Errorf("unsafe Grype archive entry %q", header.Name)
		}
		if header.Size >= stream.N {
			return errors.New("Grype archive exceeds uncompressed size limit")
		}
		if path.Clean(header.Name) != db.VulnerabilityDBFileName {
			continue
		}
		if found {
			return errors.New("duplicate Grype database in archive")
		}
		if err := writeDatabase(ctx, filepath.Join(dir, db.VulnerabilityDBFileName), reader, header.Size); err != nil {
			return err
		}
		found = true
	}
	if !found {
		return errors.New("Grype archive does not contain vulnerability.db")
	}
	return nil
}

func hasParentSegment(name string) bool {
	return strings.Contains("/"+name+"/", "/../")
}

func writeDatabase(ctx context.Context, name string, reader io.Reader, size int64) (err error) {
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()

	for offset := int64(0); offset < size; {
		if err := ctx.Err(); err != nil {
			return err
		}
		count := min(int64(adviceInterval), size-offset)
		if _, err := io.CopyN(file, reader, count); err != nil {
			return fmt.Errorf("write Grype database: %w", err)
		}
		if err := flushPages(file, offset, count); err != nil {
			return err
		}
		offset += count
	}
	return file.Sync()
}

func computeInstalledDigest(ctx context.Context, dir string) (string, error) {
	file, err := os.Open(filepath.Join(dir, db.VulnerabilityDBFileName))
	if err != nil {
		return "", err
	}
	defer file.Close()

	hash := xxhash.New64()
	for offset := int64(0); ; {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := io.CopyN(hash, file, adviceInterval)
		dropPages(file, offset, n)
		offset += n
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("xxh64:%x", hash.Sum(nil)), nil
}

func verifyInstalledDigest(ctx context.Context, dir, expected string) error {
	actual, err := computeInstalledDigest(ctx, dir)
	if err != nil {
		return err
	}
	if actual != expected {
		return errors.New("installed Grype database digest mismatch")
	}
	return nil
}
