package vulndb

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/klauspost/compress/zstd"
	"github.com/spf13/afero"
)

func TestUpdateColdAndUnchanged(t *testing.T) {
	database, built := fixtureDB(t)
	archive := fixtureArchive(t, tar.Header{Name: db.VulnerabilityDBFileName}, database)
	checksum := archiveSum(archive)
	var downloads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/db/listing.json":
			// A newer incompatible entry must not shadow the one Grype can read.
			json.NewEncoder(w).Encode(map[string]any{"available": map[string]any{"6": []any{
				listingEntry("v6.2.0", "incompatible.tar.zst", checksum, built.Add(time.Hour)),
				listingEntry("v6.1.0", "old.tar.zst", checksum, built.Add(-time.Hour)),
				listingEntry("v6.1.10", "selected.tar.zst", checksum, built),
			}}})
		case "/db/selected.tar.zst":
			downloads.Add(1)
			if r.URL.Query().Has("checksum") {
				t.Error("download request contains Grype's local checksum query parameter")
			}
			w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg := UpdateConfig{CacheDir: t.TempDir(), ListingURL: server.URL + "/db/listing.json", MaxAge: 2 * time.Hour, Now: built.Add(time.Hour)}
	abandoned := filepath.Join(cfg.CacheDir, ".staging-abandoned")
	if err := os.Mkdir(abandoned, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(abandoned, db.VulnerabilityDBFileName), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	status, updated, err := Update(t.Context(), cfg)
	if err != nil || !updated || !status.Valid || status.Stale || status.AgeHours != 1 {
		t.Fatalf("cold update = %+v, %v, %v", status, updated, err)
	}
	if status.Checksum != checksum || urlChecksum(status.From) != checksum || !status.RefreshedAt.Equal(cfg.Now) {
		t.Fatalf("unexpected archive provenance: %+v", status)
	}
	if _, err := os.Stat(abandoned); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("abandoned staging directory still exists: %v", err)
	}
	dir := filepath.Join(cfg.CacheDir, schemaDir)
	imported, err := db.ReadImportMetadata(afero.NewOsFs(), dir)
	if err != nil {
		t.Fatalf("Grype cannot read import metadata: %v", err)
	}
	digest, err := db.CalculateDBDigest(afero.NewOsFs(), filepath.Join(dir, db.VulnerabilityDBFileName))
	if err != nil || imported.Digest != digest || status.Digest != digest || imported.Source != status.From || imported.ClientVersion != "v6.1.10" {
		t.Fatalf("unexpected import metadata: %+v, digest=%s, err=%v", imported, digest, err)
	}

	snapshot := installedFiles(t, cfg.CacheDir)
	cfg.Now = cfg.Now.Add(time.Hour)
	status, updated, err = Update(t.Context(), cfg)
	if err != nil || updated || !status.Valid || status.Stale || status.AgeHours != 2 || downloads.Load() != 1 {
		t.Fatalf("unchanged update = %+v, %v, %v, downloads=%d", status, updated, err, downloads.Load())
	}
	if string(readTestFile(t, filepath.Join(dir, checkFile))) != cfg.Now.Format(time.RFC3339) {
		t.Fatal("last_update_check did not advance")
	}
	if !bytes.Equal(snapshot[db.ImportMetadataFileName], readTestFile(t, filepath.Join(dir, db.ImportMetadataFileName))) {
		t.Fatal("unchanged update rewrote import metadata")
	}
	stale, err := Status(cfg.CacheDir, cfg.MaxAge, cfg.Now.Add(time.Minute))
	if err != nil || !stale.Valid || !stale.Stale || stale.AgeHours <= 2 || !stale.RefreshedAt.Equal(built.Add(time.Hour)) {
		t.Fatalf("stale status = %+v, %v", stale, err)
	}
}

func TestRLockDoesNotCreateMissingCache(t *testing.T) {
	parent := t.TempDir()
	missing := filepath.Join(parent, "missing")
	if unlock, err := RLock(missing); unlock != nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected a missing-cache error, got %v", err)
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Fatalf("RLock left files behind: %v, %v", entries, err)
	}
}

func TestRLockBlocksUpdate(t *testing.T) {
	database, built := fixtureDB(t)
	archive := fixtureArchive(t, tar.Header{Name: db.VulnerabilityDBFileName}, database)
	checksum := archiveSum(archive)
	listingRequested := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/listing.json" {
			close(listingRequested)
			json.NewEncoder(w).Encode(listingEntry("v6.1.10", "database.tar.zst", checksum, built))
			return
		}
		w.Write(archive)
	}))
	defer server.Close()

	cfg := UpdateConfig{CacheDir: t.TempDir(), ListingURL: server.URL + "/listing.json"}
	unlock, err := RLock(cfg.CacheDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if unlock != nil {
			_ = unlock()
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	started, done := make(chan struct{}), make(chan error, 1)
	go func() {
		close(started)
		_, updated, err := Update(ctx, cfg)
		if err == nil && !updated {
			err = errors.New("expected a cold update to install the database")
		}
		done <- err
	}()
	<-started
	select {
	case <-listingRequested:
		t.Fatal("update fetched a listing while the shared lock was held")
	case err := <-done:
		t.Fatalf("update returned with the shared lock held: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	unlock = nil
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestUpdateFailuresPreserveInstalledDatabase(t *testing.T) {
	database, built := fixtureDB(t)
	archive := fixtureArchive(t, tar.Header{Name: db.VulnerabilityDBFileName}, database)
	invalidSQLite := fixtureArchive(t, tar.Header{Name: db.VulnerabilityDBFileName}, []byte("not SQLite"))
	traversal := fixtureArchive(t, tar.Header{Name: "../vulnerability.db"}, database)
	nonRegular := fixtureArchive(t, tar.Header{Name: db.VulnerabilityDBFileName, Typeflag: tar.TypeSymlink, Linkname: "external"}, nil)

	started := make(chan struct{})
	var mode atomic.Value
	mode.Store("cold")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current := mode.Load().(string)
		body := archive
		checksum := archiveSum(body)
		switch current {
		case "checksum":
			checksum = "sha256:" + strings.Repeat("0", 64)
		case "truncated", "canceled":
			body = archive[:len(archive)/2]
			checksum = "sha256:" + strings.Repeat("1", 64)
		case "sqlite":
			body = invalidSQLite
			checksum = archiveSum(body)
		case "traversal":
			body = traversal
			checksum = archiveSum(body)
		case "symlink":
			body = nonRegular
			checksum = archiveSum(body)
		}
		switch r.URL.Path {
		case "/listing.json":
			json.NewEncoder(w).Encode(listingEntry("v6.1.10", "archive.tar.zst", checksum, built))
		case "/archive.tar.zst":
			if current == "truncated" || current == "canceled" {
				w.Header().Set("Content-Length", fmt.Sprint(len(archive)))
			}
			w.Write(body)
			if current == "canceled" {
				w.(http.Flusher).Flush()
				close(started)
				<-r.Context().Done()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg := UpdateConfig{CacheDir: t.TempDir(), ListingURL: server.URL + "/listing.json", MaxAge: time.Hour, Now: built}
	if _, updated, err := Update(t.Context(), cfg); err != nil || !updated {
		t.Fatalf("install fixture: %v, %v", updated, err)
	}
	snapshot := installedFiles(t, cfg.CacheDir)
	for _, test := range []struct {
		mode string
		want string
	}{
		{"checksum", "checksum mismatch"},
		{"truncated", "unexpected EOF"},
		{"sqlite", "open Grype database"},
		{"traversal", "unsafe Grype archive entry"},
		{"symlink", "unsafe Grype archive entry"},
	} {
		t.Run(test.mode, func(t *testing.T) {
			mode.Store(test.mode)
			status, updated, err := Update(t.Context(), cfg)
			if err == nil || !strings.Contains(err.Error(), test.want) || updated || !status.Valid || status.RefreshError == "" {
				t.Fatalf("failed update = %+v, %v, %v", status, updated, err)
			}
			assertInstalled(t, cfg.CacheDir, snapshot)
		})
	}
	t.Run("canceled", func(t *testing.T) {
		mode.Store("canceled")
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		go func() {
			select {
			case <-started:
				cancel()
			case <-ctx.Done():
			}
		}()
		status, updated, err := Update(ctx, cfg)
		if !errors.Is(err, context.Canceled) || updated || !status.Valid {
			t.Fatalf("canceled update = %+v, %v, %v", status, updated, err)
		}
		assertInstalled(t, cfg.CacheDir, snapshot)
	})
}

func TestUpdateRejectsOversizedListing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(bytes.Repeat([]byte{' '}, maxListingBytes+1))
	}))
	defer server.Close()
	_, _, err := Update(t.Context(), UpdateConfig{CacheDir: t.TempDir(), ListingURL: server.URL})
	if err == nil || !strings.Contains(err.Error(), "input exceeds") {
		t.Fatalf("oversized listing error = %v", err)
	}
}

func TestDefaultListingUsesOfficialLatestDocumentOn404(t *testing.T) {
	checksum := archiveSum([]byte("fixture"))
	var requested []string
	client := &http.Client{Transport: listingTransport(func(req *http.Request) (*http.Response, error) {
		requested = append(requested, req.URL.String())
		switch req.URL.String() {
		case DefaultListingURL:
			return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
		case officialLatestURL:
			data, err := json.Marshal(listingEntry("v6.1.10", "database.tar.zst", checksum, time.Now()))
			if err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data))}, nil
		default:
			return nil, errors.New("unexpected listing URL")
		}
	})}
	entry, source, err := fetchListing(t.Context(), UpdateConfig{HTTPClient: client})
	if err != nil || len(requested) != 2 || entry.Checksum != checksum ||
		source.String() != "https://grype.anchore.io/databases/v6/database.tar.zst" {
		t.Fatalf("fetch listing = %v, %v, %v after %v", entry, source, err, requested)
	}
}

func TestResolveArchiveURLSameOriginAndSanitization(t *testing.T) {
	base, err := parseHTTPURL("https://grype.anchore.io/databases/v6/latest.json")
	if err != nil {
		t.Fatal(err)
	}
	valid := []struct {
		raw  string
		want string
	}{
		{
			raw:  "vulnerability-db_v6.1.10_2026-12-08T00:21:22Z_1796710903.tar.zst",
			want: "https://grype.anchore.io/databases/v6/vulnerability-db_v6.1.10_2026-12-08T00:21:22Z_1796710903.tar.zst",
		},
		{
			raw:  "https://grype.anchore.io/databases/v6/db.tar.zst?checksum=sha256:abc#frag",
			want: "https://grype.anchore.io/databases/v6/db.tar.zst",
		},
	}
	for _, tc := range valid {
		got, err := resolveArchiveURL(base, tc.raw)
		if err != nil || got.String() != tc.want {
			t.Fatalf("resolveArchiveURL(%q) = %v, %v, want %q", tc.raw, got, err, tc.want)
		}
	}
	for _, bad := range []string{
		"",
		"https://evil.example/db.tar.zst",
		"http://169.254.169.254/latest/meta-data",
		"http://grype.anchore.io/databases/v6/db.tar.zst",
		"../secret.tar.zst",
		"foo/../secret.tar.zst",
		"https://user@grype.anchore.io/databases/v6/db.tar.zst",
		"db with spaces.tar.zst",
	} {
		if got, err := resolveArchiveURL(base, bad); err == nil {
			t.Fatalf("resolveArchiveURL(%q) unexpectedly succeeded: %v", bad, got)
		}
	}
}

type listingTransport func(*http.Request) (*http.Response, error)

func (f listingTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestActivateRestoresPreviousDatabaseOnRenameFailure(t *testing.T) {
	cache := t.TempDir()
	active := filepath.Join(cache, schemaDir)
	if err := os.Mkdir(active, 0o700); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(active, db.VulnerabilityDBFileName)
	if err := os.WriteFile(name, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := activate(t.Context(), cache, filepath.Join(cache, "missing"), active, active+".prev"); err == nil {
		t.Fatal("expected missing staging directory to fail")
	}
	if string(readTestFile(t, name)) != "previous" {
		t.Fatal("activation did not restore the previous database")
	}
}

func fixtureDB(t *testing.T) ([]byte, time.Time) {
	t.Helper()
	dir := t.TempDir()
	writer, err := db.NewWriter(db.Config{DBDirPath: dir})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := writer.GetDBMetadata()
	if err := errors.Join(err, writer.Close()); err != nil {
		t.Fatal(err)
	}
	return readTestFile(t, filepath.Join(dir, db.VulnerabilityDBFileName)), *meta.BuildTimestamp
}

func fixtureArchive(t *testing.T, header tar.Header, data []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	encoder, err := zstd.NewWriter(&compressed, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	archive := tar.NewWriter(encoder)
	header.Mode = 0o644
	header.Size = int64(len(data))
	if err := archive.WriteHeader(&header); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(archive.Close(), encoder.Close()); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func archiveSum(body []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(body)) }

func listingEntry(schema, path, checksum string, built time.Time) map[string]any {
	return map[string]any{"schemaVersion": schema, "path": path, "checksum": checksum, "built": built}
}

func installedFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte)
	for _, name := range []string{db.VulnerabilityDBFileName, db.ImportMetadataFileName, checkFile} {
		files[name] = readTestFile(t, filepath.Join(dir, schemaDir, name))
	}
	return files
}

func assertInstalled(t *testing.T, dir string, snapshot map[string][]byte) {
	t.Helper()
	for name, current := range installedFiles(t, dir) {
		if !bytes.Equal(snapshot[name], current) {
			t.Errorf("failed refresh changed %s", name)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Name() != lockFilename || entries[1].Name() != schemaDir {
		t.Fatalf("unexpected cache directories after refresh: %v", entries)
	}
}

func readTestFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
