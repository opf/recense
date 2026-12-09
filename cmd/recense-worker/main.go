package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/opf/recense/internal/catalog"
	"github.com/opf/recense/internal/matcher"
	"github.com/opf/recense/internal/oci"
	"github.com/opf/recense/internal/protocol"
	"github.com/opf/recense/internal/vulndb"
)

var version = "dev"

const defaultMaxAge = 48 * time.Hour

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	err := execute(ctx, args, stdout)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func execute(ctx context.Context, args []string, stdout io.Writer) error {
	const commands = "expected version, db-update, db-status, scan-dir, or scan-image"
	if len(args) == 0 {
		return errors.New(commands)
	}
	command, args := args[0], args[1:]
	switch command {
	case "version":
		if len(args) != 0 {
			return errors.New("version takes no arguments")
		}
		_, err := fmt.Fprintln(stdout, version)
		return operationError("write version", err)
	case "db-update", "db-status":
		return runDB(ctx, command, args, stdout)
	case "scan-dir", "scan-image":
		return runScan(ctx, command, args, stdout)
	default:
		return errors.New(commands)
	}
}

type updateResult struct {
	Status  protocol.DBStatus `json:"status"`
	Updated bool              `json:"updated"`
}

func runDB(ctx context.Context, command string, args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	dbDir := flags.String("db-dir", "", "Grype database cache directory")
	maxAge := flags.Duration("max-age", defaultMaxAge, "maximum database age")
	var listingURL *string
	var timeout *time.Duration
	if command == "db-update" {
		listingURL = flags.String("listing-url", vulndb.DefaultListingURL, "Grype database listing URL")
		timeout = flags.Duration("timeout", 15*time.Minute, "database update timeout")
	}
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	if *dbDir == "" {
		return errors.New("--db-dir is required")
	}
	encoder := json.NewEncoder(stdout)
	if command == "db-status" {
		status, err := databaseStatus(ctx, *dbDir, *maxAge)
		if err != nil {
			return err
		}
		return operationError("write database status", encoder.Encode(status))
	}

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	status, updated, err := vulndb.Update(ctx, vulndb.UpdateConfig{
		CacheDir:   *dbDir,
		ListingURL: *listingURL,
		MaxAge:     *maxAge,
	})
	updateErr := operationError("update database", err)
	if updateErr != nil {
		status.RefreshError = updateErr.Error()
	}
	writeErr := encoder.Encode(updateResult{Status: status, Updated: updated})
	return errors.Join(updateErr, operationError("write database update result", writeErr))
}

func runScan(ctx context.Context, command string, args []string, stdout io.Writer) (err error) {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	dbDir := flags.String("db-dir", "", "Grype database cache directory")
	maxAge := flags.Duration("max-age", defaultMaxAge, "maximum database age")
	emitPackages := flags.Bool("emit-packages", false, "emit package events")
	catalogOnly := flags.Bool("catalog-only", false, "catalog packages without matching vulnerabilities")
	tempDir := flags.String("temp-dir", os.TempDir(), "parent directory for scan workspace")
	timeout := flags.Duration("timeout", 90*time.Minute, "scan timeout")
	var catalogOptions catalog.Options
	var extractOptions oci.ExtractOptions
	if command == "scan-image" {
		flags.StringVar(&extractOptions.Reference, "ref", "", "pinned image reference or archive path")
		flags.StringVar(&extractOptions.Platform, "platform", "linux/"+runtime.GOARCH, "image platform")
		flags.StringVar(&extractOptions.DockerConfigDir, "docker-config", "", "Docker configuration directory")
		flags.Int64Var(&extractOptions.MaxTotalBytes, "max-extract-bytes", oci.DefaultMaxTotalBytes, "maximum total bytes extracted from image layers")
	} else {
		flags.StringVar(&catalogOptions.Root, "root", "", "directory to scan")
		flags.StringVar(&catalogOptions.BasePath, "base-path", "", "base path for the scan (defaults to --root)")
		flags.Func("exclude", "path to exclude (repeatable)", func(value string) error {
			catalogOptions.Excludes = append(catalogOptions.Excludes, value)
			return nil
		})
	}
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	if !*catalogOnly && *dbDir == "" {
		return errors.New("--db-dir is required")
	}
	if command == "scan-image" {
		if extractOptions.Reference == "" {
			return errors.New("--ref is required")
		}
		if extractOptions.MaxTotalBytes <= 0 {
			return errors.New("--max-extract-bytes must be greater than zero")
		}
	}
	if command == "scan-dir" && catalogOptions.Root == "" {
		return errors.New("--root is required")
	}
	if catalogOptions.BasePath == "" {
		catalogOptions.BasePath = catalogOptions.Root
	}

	var buffer *bufio.Writer
	defer func() {
		if err == nil {
			return
		}
		target := stdout
		if buffer != nil {
			_ = buffer.Flush()
			target = buffer
		}
		enc := json.NewEncoder(target)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(protocol.WorkerEvent{Type: "error", Error: err.Error()})
		if buffer != nil {
			_ = buffer.Flush()
		}
	}()

	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	work, err := os.MkdirTemp(*tempDir, "recense-worker-")
	if err != nil {
		return operationError("create scan workspace", err)
	}
	defer os.RemoveAll(work)

	var identity *protocol.ImageIdentity
	if command == "scan-image" {
		extractOptions.DestDir = filepath.Join(work, "rootfs")
		identity, err = oci.Extract(ctx, extractOptions)
		if err != nil {
			return operationError("extract image", err)
		}
		catalogOptions.Root = extractOptions.DestDir
		catalogOptions.BasePath = extractOptions.DestDir
	}
	catalogOptions.OutputSBOMPath = filepath.Join(work, "sbom.json")
	catalogOptions.TempDir = work
	stats, err := catalog.CatalogDirectory(ctx, catalogOptions)
	if err != nil {
		return operationError("catalog directory", err)
	}
	if identity != nil {
		if err := os.RemoveAll(extractOptions.DestDir); err != nil {
			return operationError("remove extracted filesystem", err)
		}
	}

	buffer = bufio.NewWriter(stdout)
	defer func() { err = errors.Join(err, operationError("flush scan events", buffer.Flush())) }()
	encoder := json.NewEncoder(buffer)
	emit := func(event protocol.WorkerEvent) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return encoder.Encode(event)
	}
	if *emitPackages {
		_, err := catalog.StreamSBOMPackages(catalogOptions.OutputSBOMPath, func(pkg protocol.PackageRecord) error {
			return emit(protocol.WorkerEvent{Type: "package", Package: &pkg})
		})
		if err != nil {
			return operationError("stream packages", err)
		}
	}
	if *emitPackages || *catalogOnly {
		if err := emit(protocol.WorkerEvent{
			Type:      "inventory_completed",
			Inventory: &protocol.InventorySummary{PackageCount: stats.PackageCount},
		}); err != nil {
			return operationError("write inventory summary", err)
		}
		if err := buffer.Flush(); err != nil {
			return operationError("flush inventory events", err)
		}
	}
	if *catalogOnly {
		return nil
	}

	runtime.GC()
	debug.FreeOSMemory()
	summary, err := matcher.MatchSBOM(ctx, matcher.Options{
		SBOMPath: catalogOptions.OutputSBOMPath,
		DBDir:    *dbDir,
		TempDir:  work,
		MaxAge:   *maxAge,
	}, func(finding protocol.FindingRecord) error {
		return emit(protocol.WorkerEvent{Type: "finding", Finding: &finding})
	})
	if err != nil {
		return operationError("match vulnerabilities", err)
	}
	summary.Image = identity
	summary.PackageCount = stats.PackageCount
	summary.DurationSeconds = time.Since(started).Seconds()
	return operationError("write scan summary", emit(protocol.WorkerEvent{Type: "summary", Summary: summary}))
}

func databaseStatus(ctx context.Context, dbDir string, maxAge time.Duration) (protocol.DBStatus, error) {
	const operation = "read database status"
	if err := ctx.Err(); err != nil {
		return protocol.DBStatus{}, operationError(operation, err)
	}
	type result struct {
		status protocol.DBStatus
		err    error
	}
	done := make(chan result, 1)
	// Status can wait for an update lock and does not take a context.
	go func() {
		status, err := vulndb.Status(dbDir, maxAge, time.Now())
		done <- result{status, err}
	}()
	select {
	case res := <-done:
		return res.status, operationError(operation, res.err)
	case <-ctx.Done():
		return protocol.DBStatus{}, operationError(operation, ctx.Err())
	}
}

func parseFlags(flags *flag.FlagSet, args []string) error {
	// The flag package includes raw argument values in its diagnostics.
	flags.SetOutput(io.Discard)
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%s: invalid flags", flags.Name())
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("%s: unexpected positional arguments", flags.Name())
	}
	return nil
}

func operationError(operation string, err error) error {
	// Dependency errors can contain URLs, credentials, or remote response bodies.
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%s: timed out", operation)
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("%s: canceled", operation)
	case errors.Is(err, oci.ErrMaxExtractBytes):
		return fmt.Errorf("%s: image exceeds maximum extracted bytes", operation)
	case errors.Is(err, oci.ErrMaxFiles):
		return fmt.Errorf("%s: image exceeds maximum file count", operation)
	case errors.Is(err, oci.ErrUnsupportedTarEntry):
		return fmt.Errorf("%s: unsupported tar entry type", operation)
	case errors.Is(err, oci.ErrUnsafeTarPath):
		return fmt.Errorf("%s: unsafe tar path", operation)
	case errors.Is(err, oci.ErrPlatformMissing):
		return fmt.Errorf("%s: image platform not found", operation)
	case errors.Is(err, oci.ErrDigestMismatch):
		return fmt.Errorf("%s: image digest mismatch", operation)
	case errors.Is(err, oci.ErrUnauthorized):
		return fmt.Errorf("%s: registry authentication failed", operation)
	case errors.Is(err, oci.ErrImageNotFound):
		return fmt.Errorf("%s: image not found in registry", operation)
	case errors.Is(err, oci.ErrRateLimited):
		return fmt.Errorf("%s: registry rate limit exceeded", operation)
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("%s: file or directory does not exist", operation)
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("%s: permission denied", operation)
	default:
		return fmt.Errorf("%s failed", operation)
	}
}
