package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/opf/recense/internal/protocol"
)

type target struct {
	Kind, ID, ImageReference string
	Fields                   Event
}

var (
	errNoImageDigest = errors.New("container has no verified registry image digest")
	errNoDB          = errors.New("no valid vulnerability advisory database is available")
)

func scan(ctx context.Context, c Config, e *emitter, t target, db protocol.DBStatus, cache *imageCache) (resultErr error) {
	scanID, err := newID()
	if err != nil {
		return err
	}
	started := time.Now()
	base := Event{"recense.scan.id": scanID, "recense.target.type": t.Kind, "recense.target.id": t.ID}
	maps.Copy(base, t.Fields)
	emit := func(kind string, fields Event) error {
		merged := maps.Clone(base)
		maps.Copy(merged, fields)
		return e.emit(kind, merged)
	}
	completion := Event{}
	defer func() {
		completion["recense.scan.duration_seconds"] = time.Since(started).Seconds()
		addDBFields(completion, db, c.DBMaxAge)
		if resultErr != nil {
			completion["recense.status"] = "failed"
			completion["recense.error"] = resultErr.Error()
		}
		resultErr = errors.Join(resultErr, emit("vulnerability.scan_completed", completion))
	}()

	image := t.Kind == "container"
	if image && t.ImageReference == "" {
		return errNoImageDigest
	}
	key := snapshotKey(c.HostID, t)
	due := c.snapshots == nil || c.snapshots.due(key, started)
	if !db.Valid && !due {
		return errNoDB
	}
	inventoryCompleted := false
	completeInventory := func(count int) error {
		if err := emit("software.inventory_completed", Event{"recense.status": "success", "recense.package.count": count}); err != nil {
			return err
		}
		inventoryCompleted = true
		completion["recense.inventory.snapshot_sent"] = true
		if c.snapshots != nil {
			if err := c.snapshots.record(key, time.Now()); err != nil {
				return emit("agent.error", Event{"recense.stage": "inventory_schedule", "recense.error": "inventory schedule could not be saved; a restart may repeat snapshots"})
			}
		}
		return nil
	}
	var records scanStream
	var staging *cacheWrite
	var badCache bool
	var cacheHit bool
	defer func() {
		if staging != nil {
			staging.discard()
		}
	}()
	consume := func(line []byte, expected string) error {
		kind, err := records.consume(line, expected, due, emit)
		if err != nil {
			return err
		}
		if kind == "inventory_completed" && due {
			return completeInventory(records.inventory.PackageCount)
		}
		if staging != nil {
			switch kind {
			case "package":
				err = staging.packages.line(line)
			case "finding":
				err = staging.findings.line(line)
			}
			if err != nil {
				badCache = badCache || !errors.Is(err, errImageCacheLimit)
				staging.discard()
				staging = nil
			}
		}
		return nil
	}
	runScan := func(catalogOnly bool) error {
		if err := runWorker(ctx, c, scanArgs(c, t, due || image, catalogOnly), func(line []byte) error {
			return consume(line, "")
		}); err != nil {
			if records.workerErr != "" && ctx.Err() == nil {
				return errors.New(records.workerErr)
			}
			return err
		}
		return nil
	}
	if !db.Valid {
		err := runScan(true)
		if err == nil && !inventoryCompleted {
			err = errors.New("recense-worker inventory completion is missing")
		}
		if err != nil {
			return errors.Join(errNoDB, emit("agent.error", Event{"recense.stage": "inventory_scan", "recense.error": err.Error()}))
		}
		return errNoDB
	}

	digest := imageDigest(t.ImageReference)
	scanner := scannerIdentity(c.Version)
	cacheKey := func(digest string) string {
		return imageCacheKey(digest, c.Platform, db.Digest, scanner)
	}
	if image && cache != nil && db.Digest != "" {
		path, summary, err := cache.lookup(cacheKey(digest))
		if err != nil {
			_ = cache.remove(path)
			badCache = true
		}
		if summary != nil {
			cacheHit = true
			completion["recense.cache.hit"] = true
			completion["recense.target.image.verified_digest"] = summary.Image.VerifiedDigest
			replay := func(name, kind string) error {
				return replayCacheFile(ctx, filepath.Join(path, name), func(line []byte) error {
					return consume(line, kind)
				})
			}
			if due {
				err = replay(cachePackages, "package")
			}
			if err == nil {
				err = replay(cacheFindings, "finding")
			}
			records.summary = summary
			if err == nil {
				err = records.validate(due)
			}
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				// Some events may already have reached the collector under this scan ID.
				_ = cache.remove(path)
				return errors.New("could not replay cached image scan")
			}
		} else {
			staging, err = cache.begin()
			badCache = badCache || err != nil
		}
	}

	if !cacheHit {
		if err := runScan(false); err != nil {
			return err
		}
		if err := records.validate(due || image); err != nil {
			return err
		}
		summary := records.summary
		if image {
			if summary.Image == nil || summary.Image.VerifiedDigest == "" {
				return errors.New("recense-worker did not report a verified image digest")
			}
			completion["recense.cache.hit"] = false
			completion["recense.target.image.verified_digest"] = summary.Image.VerifiedDigest
		}
		dbChanged := summary.DB.Digest != "" && db.Digest != summary.DB.Digest
		if staging != nil && !dbChanged && cmp.Or(summary.ScannerVersion, protocol.ScannerVersion) == protocol.ScannerVersion {
			err := cache.commit(staging, cacheKey(digest), cacheKey(imageDigest(summary.Image.VerifiedDigest)), summary)
			badCache = badCache || (err != nil && !errors.Is(err, errImageCacheLimit))
		}
		if dbChanged {
			// A DB replacement between status and scan changes the scan's provenance.
			summary.DB.RefreshError = db.RefreshError
			db = summary.DB
		}
	}

	if badCache {
		if err := emit("agent.error", Event{"recense.stage": "image_cache", "recense.error": "could not use node image cache"}); err != nil {
			return err
		}
	}
	summary := records.summary
	if due && !inventoryCompleted {
		if err := completeInventory(summary.PackageCount); err != nil {
			return err
		}
	}
	maps.Copy(completion, Event{
		"recense.status":                            "success",
		"recense.package.count":                     summary.PackageCount,
		"recense.vulnerability.count":               summary.FindingCount,
		"recense.vulnerability.fix_available_count": summary.FixAvailableCount,
		"recense.inventory.snapshot_sent":           inventoryCompleted,
		"recense.scanner.name":                      cmp.Or(summary.ScannerName, protocol.ScannerName),
		"recense.scanner.version":                   protocol.ScannerVersion,
	})
	for _, severity := range []string{"critical", "high", "medium", "low", "negligible", "unknown"} {
		completion["recense.vulnerability."+severity+"_count"] = summary.SeverityCounts[severity]
	}
	return nil
}

func scanArgs(c Config, t target, emitPackages, catalogOnly bool) []string {
	image := t.Kind == "container"
	var args []string
	if image {
		args = []string{"scan-image", "--ref", t.ImageReference, "--platform", c.Platform,
			"--max-extract-bytes=" + strconv.FormatInt(c.MaxExtractBytes, 10)}
		if c.DockerConfig != "" {
			args = append(args, "--docker-config", c.DockerConfig)
		}
	} else {
		args = []string{"scan-dir", "--root", c.Root, "--base-path", c.Root}
		for _, path := range []string{"proc", "sys", "dev", "run", "tmp", "var/log", "var/cache", "var/lib/docker",
			"var/lib/containerd", "var/lib/kubelet", "var/lib/recense", "mnt/k8s-disks", c.CacheDir, c.TempDir} {
			if filepath.IsAbs(path) {
				relative, err := filepath.Rel(c.Root, path)
				if err != nil || relative == "." || !filepath.IsLocal(relative) {
					continue
				}
				path = relative
			}
			args = append(args, "--exclude", filepath.ToSlash(path))
		}
	}
	if catalogOnly {
		args = append(args, "--catalog-only=true")
	} else {
		args = append(args, "--db-dir", c.dbDir(), "--max-age", c.DBMaxAge.String())
	}
	return append(args, "--emit-packages="+strconv.FormatBool(emitPackages), "--timeout", c.Timeout.String())
}

type scanStream struct {
	packages, findings int
	inventory          *protocol.InventorySummary
	summary            *protocol.ScanSummary
	workerErr          string
}

func (s *scanStream) consume(line []byte, expected string, emitPackages bool, emit func(string, Event) error) (string, error) {
	var event protocol.WorkerEvent
	if s.summary != nil || s.workerErr != "" || json.Unmarshal(line, &event) != nil || (expected != "" && event.Type != expected) {
		return "", errors.New("invalid recense-worker scan stream")
	}
	switch event.Type {
	case "package":
		if event.Package != nil && s.inventory == nil {
			s.packages++
			if emitPackages {
				return event.Type, emit("software.inventory", packageFields(*event.Package))
			}
			return event.Type, nil
		}
	case "inventory_completed":
		if event.Inventory != nil && s.inventory == nil && s.findings == 0 && event.Inventory.PackageCount == s.packages {
			s.inventory = event.Inventory
			return event.Type, nil
		}
	case "finding":
		if event.Finding != nil {
			s.findings++
			f := event.Finding
			fields := packageFields(f.Package)
			fields["recense.vulnerability.id"] = f.VulnerabilityID
			fields["recense.vulnerability.namespace"] = f.VulnerabilityNamespace
			fields["recense.vulnerability.severity"] = f.VulnerabilitySeverity
			fields["recense.vulnerability.fix.state"] = f.FixState
			fields["recense.vulnerability.fix.versions"] = stringArray(f.FixVersions)
			fields["recense.vulnerability.fix.available"] = len(f.FixVersions) > 0
			fields["recense.scanner.name"] = protocol.ScannerName
			return event.Type, emit("vulnerability.finding", fields)
		}
	case "summary":
		if event.Summary != nil {
			s.summary = event.Summary
			return event.Type, nil
		}
	case "error":
		if expected == "" && event.Error != "" && len(event.Error) <= 200 && !strings.ContainsAny(event.Error, "\r\n") {
			s.workerErr = event.Error
			return event.Type, nil
		}
	}
	return "", errors.New("invalid recense-worker scan record")
}

func (s *scanStream) validate(expectPackages bool) error {
	if s.summary == nil {
		return errors.New("recense-worker scan summary is missing")
	}
	if s.summary.PackageCount < 0 || s.summary.FindingCount != s.findings ||
		(s.inventory != nil && s.summary.PackageCount != s.inventory.PackageCount) ||
		(expectPackages && s.summary.PackageCount != s.packages) {
		return errors.New("recense-worker scan summary does not match streamed records")
	}
	return nil
}

func packageFields(p protocol.PackageRecord) Event {
	return Event{"recense.package.id": p.ID, "recense.package.name": p.Name, "recense.package.version": p.Version,
		"recense.package.type": p.Type, "recense.package.purl": p.PURL, "recense.package.paths": stringArray(p.Paths)}
}

func stringArray(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func addDBFields(fields Event, db protocol.DBStatus, maxAge time.Duration) {
	fields["recense.vulnerability.db.valid"] = db.Valid
	if db.Valid || db.Built != "" || db.SchemaVersion != "" || db.RefreshError != "" {
		age := db.AgeHours
		if built, err := time.Parse(time.RFC3339, db.Built); err == nil {
			age = time.Since(built).Hours()
		}
		fields["recense.vulnerability.db.built_at"] = db.Built
		fields["recense.vulnerability.db.schema_version"] = db.SchemaVersion
		fields["recense.vulnerability.db.age_hours"] = age
		if db.Stale || (db.Valid && (age > maxAge.Hours() || db.RefreshError != "")) {
			fields["recense.vulnerability.db.stale"] = true
		}
	}
	if db.RefreshError != "" {
		fields["recense.vulnerability.db.refresh_error"] = db.RefreshError
	}
}
