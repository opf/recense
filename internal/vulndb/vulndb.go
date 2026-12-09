// Package vulndb manages a Grype v6 advisory database cache.
package vulndb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/opf/recense/internal/protocol"
)

const (
	schemaDir     = "6"
	checkFile     = "last_update_check"
	stagingPrefix = ".staging-"
)

// Status reports the installed database's provenance and age.
func Status(cacheDir string, maxAge time.Duration, now time.Time) (protocol.DBStatus, error) {
	unlock, err := RLock(cacheDir)
	if err != nil {
		return protocol.DBStatus{}, err
	}
	defer unlock()
	return StatusUnlocked(cacheDir, maxAge, now)
}

// StatusUnlocked reports the installed database's status while the caller holds a cache lock.
func StatusUnlocked(cacheDir string, maxAge time.Duration, now time.Time) (protocol.DBStatus, error) {
	return readStatus(filepath.Join(cacheDir, schemaDir), maxAge, now)
}

func readStatus(dir string, maxAge time.Duration, now time.Time) (protocol.DBStatus, error) {
	status, err := databaseStatus(dir, maxAge, now)
	if err != nil {
		return status, err
	}
	file, err := os.Open(filepath.Join(dir, db.ImportMetadataFileName))
	if err != nil {
		return protocol.DBStatus{}, fmt.Errorf("open Grype import metadata: %w", err)
	}
	defer file.Close()
	data, err := readBounded(file, maxListingBytes)
	if err != nil {
		return protocol.DBStatus{}, fmt.Errorf("read Grype import metadata: %w", err)
	}
	var imported struct {
		db.ImportMetadata
		Checksum string `json:"checksum"`
	}
	if err := json.Unmarshal(data, &imported); err != nil {
		return protocol.DBStatus{}, fmt.Errorf("parse Grype import metadata: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		return protocol.DBStatus{}, err
	}
	status.From = imported.Source
	status.Digest = imported.Digest
	status.Checksum = imported.Checksum
	if status.Checksum == "" {
		status.Checksum = urlChecksum(imported.Source)
	}
	status.RefreshedAt = info.ModTime().UTC()
	return status, nil
}

func databaseStatus(dir string, maxAge time.Duration, now time.Time) (protocol.DBStatus, error) {
	path := filepath.Join(dir, db.VulnerabilityDBFileName)
	info, err := os.Stat(path)
	if err != nil {
		return protocol.DBStatus{}, err
	}
	if !info.Mode().IsRegular() {
		return protocol.DBStatus{}, fmt.Errorf("expected a regular Grype database file at %q", path)
	}
	reader, err := db.NewReader(db.Config{DBDirPath: dir})
	if err != nil {
		return protocol.DBStatus{}, fmt.Errorf("open Grype database: %w", err)
	}
	meta, err := reader.GetDBMetadata()
	if err := errors.Join(err, reader.Close()); err != nil {
		return protocol.DBStatus{}, fmt.Errorf("read Grype database metadata: %w", err)
	}
	if meta == nil || meta.Model != db.ModelVersion || meta.Revision < 0 ||
		meta.Revision > db.Revision || meta.Addition < 0 || meta.BuildTimestamp == nil || meta.BuildTimestamp.IsZero() {
		return protocol.DBStatus{}, errors.New("invalid or incompatible Grype database metadata")
	}
	age := now.Sub(*meta.BuildTimestamp)
	return protocol.DBStatus{
		SchemaVersion: fmt.Sprintf("v%d.%d.%d", meta.Model, meta.Revision, meta.Addition),
		Built:         meta.BuildTimestamp.UTC().Format(time.RFC3339),
		Valid:         true,
		Stale:         age > maxAge,
		AgeHours:      age.Hours(),
	}, nil
}

// Update installs the newest compatible database advertised by the listing.
func Update(ctx context.Context, cfg UpdateConfig) (status protocol.DBStatus, updated bool, err error) {
	if cfg.CacheDir == "" {
		return status, false, errors.New("Grype cache directory is required")
	}
	if err := os.MkdirAll(cfg.CacheDir, 0o700); err != nil {
		return status, false, err
	}
	lock, err := lockCache(ctx, cfg.CacheDir, true)
	if err != nil {
		return status, false, err
	}
	defer lock.Close()

	active := filepath.Join(cfg.CacheDir, schemaDir)
	previous := active + ".prev"
	// Recover an interrupted swap before inspecting the active database.
	if _, err := os.Lstat(active); errors.Is(err, os.ErrNotExist) {
		if err := os.Rename(previous, active); err != nil && !errors.Is(err, os.ErrNotExist) {
			return status, false, fmt.Errorf("restore previous Grype database: %w", err)
		}
	}
	now := cfg.Now
	if now.IsZero() {
		now = time.Now()
	}
	status, _ = readStatus(active, cfg.MaxAge, now)
	defer func() {
		if err != nil {
			status.RefreshError = err.Error()
		}
	}()

	entries, err := os.ReadDir(cfg.CacheDir)
	if err != nil {
		return status, false, err
	}
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), stagingPrefix) {
			if err := os.RemoveAll(filepath.Join(cfg.CacheDir, entry.Name())); err != nil {
				return status, false, fmt.Errorf("remove abandoned Grype staging directory: %w", err)
			}
		}
	}

	entry, source, err := fetchListing(ctx, cfg)
	if err != nil {
		return status, false, err
	}
	if status.Valid && (status.Checksum == entry.Checksum || urlChecksum(status.From) == entry.Checksum) {
		if err := verifyInstalledDigest(ctx, active, status.Digest); err == nil {
			return status, false, updateCheck(ctx, active, now)
		}
	}
	if err := ctx.Err(); err != nil {
		return status, false, err
	}
	staging, err := os.MkdirTemp(cfg.CacheDir, stagingPrefix)
	if err != nil {
		return status, false, err
	}
	defer os.RemoveAll(staging)

	if err := download(ctx, cfg.client(), source, entry.Checksum, staging); err != nil {
		return status, false, err
	}
	// Release the 128 MiB zstd decoder window back to the OS before SQLite hydration.
	runtime.GC()
	debug.FreeOSMemory()
	next, err := databaseStatus(staging, cfg.MaxAge, now)
	if err != nil {
		return status, false, err
	}
	if err := db.Hydrater()(staging); err != nil {
		return status, false, fmt.Errorf("hydrate Grype database: %w", err)
	}
	if err := syncHydratedDB(filepath.Join(staging, db.VulnerabilityDBFileName)); err != nil {
		return status, false, fmt.Errorf("sync hydrated Grype database: %w", err)
	}
	runtime.GC()
	debug.FreeOSMemory()
	digest, err := computeInstalledDigest(ctx, staging)
	if err != nil {
		return status, false, fmt.Errorf("hash Grype database: %w", err)
	}
	query := source.Query()
	query.Set("checksum", entry.Checksum)
	source.RawQuery = query.Encode()
	next.From = source.String()
	next.Digest = digest
	next.Checksum = entry.Checksum
	next.RefreshedAt = now.UTC()

	metadata := db.ImportMetadata{
		Digest:        next.Digest,
		Source:        next.From,
		ClientVersion: fmt.Sprintf("v%d.%d.%d", db.ModelVersion, db.Revision, db.Addition),
	}
	if err := writeImport(staging, metadata, next.RefreshedAt); err != nil {
		return status, false, err
	}
	if err := writeSynced(filepath.Join(staging, checkFile), []byte(now.UTC().Format(time.RFC3339))); err != nil {
		return status, false, err
	}
	if err := syncDirectory(staging); err != nil {
		return status, false, err
	}
	if err := activate(ctx, cfg.CacheDir, staging, active, previous); err != nil {
		return status, false, err
	}
	return next, true, nil
}

func syncHydratedDB(path string) (err error) {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	if err := file.Sync(); err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	dropPages(file, 0, info.Size())
	return nil
}

func updateCheck(ctx context.Context, dir string, now time.Time) error {
	file, err := os.CreateTemp(dir, ".last-update-check-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err := file.WriteString(now.UTC().Format(time.RFC3339)); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := file.Chmod(0o644); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Rename(file.Name(), filepath.Join(dir, checkFile))
}

func writeImport(dir string, metadata db.ImportMetadata, now time.Time) error {
	data, err := json.MarshalIndent(metadata, "", " ")
	if err != nil {
		return err
	}
	name := filepath.Join(dir, db.ImportMetadataFileName)
	if err := writeSynced(name, append(data, '\n')); err != nil {
		return err
	}
	if err := os.Chtimes(name, now, now); err != nil {
		return err
	}
	file, err := os.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}

func writeSynced(name string, data []byte) error {
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	return errors.Join(err, file.Sync(), file.Close())
}

func syncDirectory(dir string) error {
	file, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}

func activate(ctx context.Context, cacheDir, staging, active, previous string) error {
	if err := os.RemoveAll(previous); err != nil {
		return fmt.Errorf("remove old Grype backup: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	moveErr := os.Rename(active, previous)
	if moveErr != nil && !errors.Is(moveErr, os.ErrNotExist) {
		return fmt.Errorf("back up Grype database: %w", moveErr)
	}
	restore := func() error {
		if moveErr == nil {
			return os.Rename(previous, active)
		}
		return nil
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(err, restore())
	}
	if err := os.Rename(staging, active); err != nil {
		return errors.Join(fmt.Errorf("activate Grype database: %w", err), restore())
	}
	if err := errors.Join(syncDirectory(cacheDir), ctx.Err()); err != nil {
		if undoErr := os.Rename(active, staging); undoErr != nil {
			return errors.Join(err, undoErr)
		}
		return errors.Join(err, restore())
	}
	// The new database is committed. A leftover backup can be removed on the next update.
	_ = os.RemoveAll(previous)
	return nil
}
