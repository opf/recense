package agent

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opf/recense/internal/protocol"
)

func cacheFixture(t *testing.T, dir string, limit int64) *imageCache {
	t.Helper()
	cache, err := openImageCache(dir, limit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cache.lock.Close() })
	return cache
}

func cacheReport(t *testing.T, cache *imageCache, requestedKey, verifiedKey string, db protocol.DBStatus) *protocol.ScanSummary {
	t.Helper()
	staging, err := cache.begin()
	if err != nil {
		t.Fatal(err)
	}
	defer staging.discard()
	var stream scanStream
	for _, line := range strings.Split(strings.TrimSpace(fixtureScan(t, true, db)), "\n") {
		kind, err := stream.consume([]byte(line), "", false, func(string, Event) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		switch kind {
		case "package":
			err = staging.packages.line([]byte(line))
		case "finding":
			err = staging.findings.line([]byte(line))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := cache.commit(staging, requestedKey, verifiedKey, stream.summary); err != nil {
		t.Fatal(err)
	}
	return stream.summary
}

func TestImageCacheKeyIncludesScanInputs(t *testing.T) {
	db := fixtureDB()
	cache := cacheFixture(t, t.TempDir(), defaultImageCacheBytes)
	platform := "linux/amd64"
	const version = "1.2.3"
	identity := scannerIdentity(version)
	if want := "v1:recense=" + version + ":syft=" + protocol.SyftVersion + ":grype=" + protocol.ScannerVersion; identity != want {
		t.Fatalf("scanner identity = %q, want %q", identity, want)
	}
	inputs := [4]string{requestedDigest, platform, db.Digest, identity}
	key := imageCacheKey(inputs[0], inputs[1], inputs[2], inputs[3])
	verifiedKey := imageCacheKey(verifiedDigest, inputs[1], inputs[2], inputs[3])
	cacheReport(t, cache, key, verifiedKey, db)
	for _, lookup := range []string{key, verifiedKey} {
		path, got, err := cache.lookup(lookup)
		if err != nil || got == nil || got.Image.VerifiedDigest != verifiedDigest || got.DB.Digest != db.Digest {
			t.Fatalf("cache miss for %s: %#v, %v", lookup, got, err)
		}
		for _, name := range []string{cachePackages, cacheFindings, cacheSummary} {
			if _, err := os.Stat(filepath.Join(path, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i, value := range []string{"sha256:different-image", "linux/arm64", "new-db-digest", identity + "-new-grype"} {
		changed := inputs
		changed[i] = value
		key := imageCacheKey(changed[0], changed[1], changed[2], changed[3])
		if _, got, err := cache.lookup(key); err != nil || got != nil {
			t.Fatalf("reused incompatible cache entry for %v: %#v, %v", changed, got, err)
		}
	}
	for _, identity := range []string{
		scannerIdentity("1.2.4"),
		strings.Replace(identity, ":syft="+protocol.SyftVersion+":", ":syft=new-syft:", 1),
	} {
		key := imageCacheKey(requestedDigest, platform, db.Digest, identity)
		if _, got, err := cache.lookup(key); err != nil || got != nil {
			t.Fatalf("reused incompatible cache entry for %s: %#v, %v", identity, got, err)
		}
	}
}

func TestImageCacheEvictsLeastRecentlyUsed(t *testing.T) {
	cache := cacheFixture(t, t.TempDir(), defaultImageCacheBytes)
	db := fixtureDB()
	key := func(digest string) string {
		return imageCacheKey(digest, "linux/amd64", db.Digest, scannerIdentity(""))
	}
	cold, recent, newest, alias := key("cold"), key("recent"), key("newest"), key("alias")
	cacheReport(t, cache, alias, recent, db)
	cacheReport(t, cache, cold, cold, db)
	var size int64
	for _, name := range []string{cachePackages, cacheFindings, cacheSummary} {
		info, err := os.Stat(filepath.Join(cache.dir, recent, name))
		if err != nil {
			t.Fatal(err)
		}
		size += info.Size()
	}
	cache.limit = 2*size + 128
	now := time.Now()
	for _, path := range []string{recent, cold} {
		when := now.Add(-time.Hour)
		if path == recent {
			when = when.Add(-time.Hour)
		}
		if err := os.Chtimes(filepath.Join(cache.dir, path), when, when); err != nil {
			t.Fatal(err)
		}
	}
	if _, got, err := cache.lookup(alias); err != nil || got == nil {
		t.Fatalf("alias lookup failed: %v", err)
	}
	cacheReport(t, cache, newest, newest, db)
	for _, value := range []string{alias, recent, newest} {
		if _, got, err := cache.lookup(value); err != nil || got == nil {
			t.Fatalf("cache evicted recently used entry %s: %v", value, err)
		}
	}
	if _, got, err := cache.lookup(cold); err != nil || got != nil {
		t.Fatalf("oldest entry was retained: %#v, %v", got, err)
	}
}

func TestImageCacheInterruptedAndOversizedWrites(t *testing.T) {
	dir := t.TempDir()
	cache := cacheFixture(t, dir, defaultImageCacheBytes)
	db := fixtureDB()
	key := imageCacheKey(requestedDigest, "linux/amd64", db.Digest, scannerIdentity(""))
	staging, err := cache.begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := staging.packages.line([]byte("partial output")); err != nil {
		t.Fatal(err)
	}
	if _, got, err := cache.lookup(key); err != nil || got != nil {
		t.Fatalf("partial cache entry visible: %#v, %v", got, err)
	}
	staging.packages.file.Close()
	staging.findings.file.Close()
	cache.lock.Close()
	cache = cacheFixture(t, dir, 32)
	if _, err := os.Stat(staging.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("interrupted staging directory remains: %v", err)
	}
	staging, err = cache.begin()
	if err != nil {
		t.Fatal(err)
	}
	defer staging.discard()
	if err := cache.commit(staging, key, key, &protocol.ScanSummary{DB: db}); !errors.Is(err, errImageCacheLimit) {
		t.Fatalf("oversized entry result = %v", err)
	}
	if _, got, err := cache.lookup(key); err != nil || got != nil {
		t.Fatalf("oversized cache entry visible: %#v, %v", got, err)
	}
}

func TestImageScanCacheInvalidationAndSnapshotGating(t *testing.T) {
	db := fixtureDB()
	worker := fixtureWorker(t, db)
	c := collectionConfig(t, worker)
	c.DockerConfig = filepath.Join(filepath.Dir(worker), "registry-auth")
	schedule, err := loadSnapshotSchedule(c.StateFile, c.InventoryInterval)
	if err != nil {
		t.Fatal(err)
	}
	c.snapshots = schedule
	cache := cacheFixture(t, c.CacheDir, defaultImageCacheBytes)
	target := target{Kind: "container", ID: "replica", ImageReference: requestedRef}
	run := func(hit, packages bool) {
		t.Helper()
		var b bytes.Buffer
		if err := scan(t.Context(), c, &emitter{writer: &b}, target, db, cache); err != nil {
			t.Fatal(err)
		}
		rows := events(t, &b)
		assertFields(t, rows[len(rows)-1], Event{"recense.cache.hit": hit, "recense.inventory.snapshot_sent": packages})
		if got := len(rowsOf(rows, "software.inventory")); (packages && got != 2) || (!packages && got != 0) {
			t.Fatalf("unexpected package count %d (snapshot due: %v)", got, packages)
		}
	}
	run(false, true)
	run(true, false)
	c.Version = "2.0.0"
	run(false, false)
	run(true, false)
	db.Digest = "updated-db"
	imageFixture := filepath.Join(filepath.Dir(worker), "image")
	writeFixture(t, imageFixture, fixtureScan(t, true, db), 0600)
	run(false, false)
	c.Platform = "linux/386"
	run(false, false)
	target.ImageReference = repository + "@sha256:" + strings.Repeat("3", 64)
	writeFixture(t, imageFixture, strings.ReplaceAll(fixtureScan(t, true, db), verifiedDigest, imageDigest(target.ImageReference)), 0600)
	run(false, false)
	run(true, false)
	// The agent must not cache results under its own scanner version if a
	// separately installed worker reports a different version.
	db.Digest = "updated-again"
	writeFixture(t, imageFixture, strings.ReplaceAll(fixtureScan(t, true, db), protocol.ScannerVersion, "old-scanner"), 0600)
	run(false, false)
	run(false, false)
	if calls := workerCalls(t, worker); strings.Count(calls, "scan-image ") != 7 ||
		!strings.Contains(calls, "--docker-config "+c.DockerConfig) {
		t.Fatalf("unexpected image worker calls: %s", calls)
	}
}

func TestFailedImageWorkerDoesNotCommitCache(t *testing.T) {
	db := fixtureDB()
	c := DefaultConfig()
	cache := cacheFixture(t, t.TempDir(), defaultImageCacheBytes)
	dir := t.TempDir()
	writeFixture(t, filepath.Join(dir, "image"), fixtureScan(t, true, db), 0600)
	c.Worker = scriptWorker(t, filepath.Join(dir, "worker"), "cat \"${0%/*}/image\"\nexit 1\n")
	var b bytes.Buffer
	err := scan(t.Context(), c, &emitter{writer: &b}, target{Kind: "container", ID: "c", ImageReference: requestedRef}, db, cache)
	if err == nil {
		t.Fatal("accepted failed worker")
	}
	if entries, err := os.ReadDir(cache.dir); err != nil || len(entries) != 0 {
		t.Fatalf("failed scan left cache entries: %v, %v", entries, err)
	}
}
