// Package matcher streams Grype findings from a Syft JSON SBOM and a local
// vulnerability database.
package matcher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/pkg"
	"github.com/opf/recense/internal/protocol"
	"github.com/opf/recense/internal/vulndb"
)

// Options identifies the scan inputs and the parent directory for temporary files.
type Options struct {
	SBOMPath string
	DBDir    string // Grype database cache directory.
	TempDir  string // Defaults to the system temporary directory.
	MaxAge   time.Duration
}

// MatchSBOM emits findings after collecting suppressions from all packages.
// If the scan or emit fails, it returns an error and no summary. Earlier
// findings may already have been emitted.
func MatchSBOM(ctx context.Context, opts Options, emit func(protocol.FindingRecord) error) (*protocol.ScanSummary, error) {
	started := time.Now()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if emit == nil {
		return nil, errors.New("finding callback is required")
	}
	unlock, err := vulndb.RLockContext(ctx, opts.DBDir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if opts.MaxAge <= 0 {
		opts.MaxAge = 48 * time.Hour
	}

	work, err := os.MkdirTemp(opts.TempDir, "recense-matcher-")
	if err != nil {
		return nil, fmt.Errorf("create matcher workspace: %w", err)
	}
	defer os.RemoveAll(work)

	packageFile, err := os.Create(filepath.Join(work, "packages.ndjson"))
	if err != nil {
		return nil, fmt.Errorf("create package spool: %w", err)
	}
	defer packageFile.Close()
	defer dropPageCache(packageFile)
	payloads := newPackageStore(&scanFile{File: packageFile, ctx: ctx})
	packages, packageCount, err := readSBOM(ctx, opts.SBOMPath, payloads)
	if err != nil {
		return nil, fmt.Errorf("read SBOM: %w", err)
	}
	payloads.file.dropWrittenCache()
	// Release the transient SBOM decoding buffers before matching.
	debug.FreeOSMemory()

	candidates, err := os.Create(filepath.Join(work, "candidates.ndjson"))
	if err != nil {
		return nil, fmt.Errorf("create candidate spool: %w", err)
	}
	defer candidates.Close()
	defer dropPageCache(candidates)
	spool := &scanFile{File: candidates, ctx: ctx}

	status, err := vulndb.StatusUnlocked(opts.DBDir, opts.MaxAge, time.Now())
	if err != nil {
		return nil, err
	}
	dbDir := filepath.Join(opts.DBDir, fmt.Sprint(v6.ModelVersion))
	filter, err := collectCandidates(ctx, dbDir, spool, packages, payloads)
	if err != nil {
		return nil, err
	}
	spool.dropWrittenCache()
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("rewind candidate spool: %w", err)
	}

	summary := newSummary(packageCount, status)
	err = replayCandidates(ctx, spool, packages, payloads, filter, func(finding protocol.FindingRecord) error {
		countFinding(summary, finding)
		return emit(finding)
	})
	if err != nil {
		return nil, fmt.Errorf("replay candidates: %w", err)
	}
	summary.DurationSeconds = time.Since(started).Seconds()
	return summary, nil
}

func readSBOM(ctx context.Context, path string, payloads *packageStore) ([]pkg.Package, int, error) {
	input, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer input.Close()
	defer dropPageCache(input)
	return loadPackages(&scanFile{File: input, ctx: ctx}, payloads)
}

func collectCandidates(ctx context.Context, dbDir string, spool *scanFile, packages []pkg.Package, payloads *packageStore) (ignoreIndex, error) {
	if err := ctx.Err(); err != nil {
		return ignoreIndex{}, err
	}
	dbFile, err := os.Open(filepath.Join(dbDir, v6.VulnerabilityDBFileName))
	if err != nil {
		return ignoreIndex{}, fmt.Errorf("open DB file: %w", err)
	}
	defer dbFile.Close()
	defer dropPageCache(dbFile)

	reader, err := v6.NewReader(v6.Config{DBDirPath: dbDir})
	if err != nil {
		return ignoreIndex{}, fmt.Errorf("open Grype DB: %w", err)
	}
	defer reader.Close()
	provider := newPagedProvider(ctx, reader, dbFile)
	filter, err := writeCandidates(ctx, spool, provider, packages, payloads)
	if err != nil {
		return ignoreIndex{}, fmt.Errorf("write candidates: %w", err)
	}
	return filter, nil
}

func newSummary(packageCount int, db protocol.DBStatus) *protocol.ScanSummary {
	return &protocol.ScanSummary{
		PackageCount:   packageCount,
		ScannerName:    protocol.ScannerName,
		ScannerVersion: protocol.ScannerVersion,
		DB:             db,
		SeverityCounts: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "negligible": 0, "unknown": 0},
	}
}

func countFinding(s *protocol.ScanSummary, finding protocol.FindingRecord) {
	s.FindingCount++
	if len(finding.FixVersions) > 0 {
		s.FixAvailableCount++
	}
	severity := strings.ToLower(finding.VulnerabilitySeverity)
	if _, ok := s.SeverityCounts[severity]; !ok {
		severity = "unknown"
	}
	s.SeverityCounts[severity]++
}
