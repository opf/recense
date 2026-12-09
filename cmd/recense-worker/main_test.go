package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/klauspost/compress/zstd"
	"github.com/opf/recense/internal/protocol"
)

const (
	packagePath = "node_modules/test-package/package.json"
	packageJSON = `{"name":"test-package","version":"1.0.0"}`
	dbSource    = "https://example.test/grype.tar.zst"
	dbDigest    = "xxh64:0123456789abcdef"
)

var dbSchemaVersion = fmt.Sprintf("v%d.%d.%d", v6.ModelVersion, v6.Revision, v6.Addition)

func TestVersion(t *testing.T) {
	stdout, stderr, code := runWorker(t, "version")
	if code != 0 || stderr != "" || stdout != version+"\n" {
		t.Fatalf("version returned %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestScanDir(t *testing.T) {
	dbDir, built := newDatabase(t)
	base, temp := t.TempDir(), t.TempDir()
	root := filepath.Join(base, "root")
	putFile(t, filepath.Join(root, packagePath), packageJSON)
	putFile(t, filepath.Join(root, "first", packagePath), packageJSON)
	putFile(t, filepath.Join(root, "second", packagePath), packageJSON)

	args := []string{"scan-dir", "--root", root, "--base-path", base,
		"--exclude", "first", "--exclude", "./second/**",
		"--db-dir", dbDir, "--temp-dir", temp, "--max-age", "1h"}
	stdout, stderr, code := runWorker(t, append(slices.Clone(args), "--emit-packages")...)
	if code != 0 || stderr != "" {
		t.Fatalf("scan-dir returned %d, stderr %q", code, stderr)
	}
	summary := checkScan(t, stdout, "/root/"+packagePath)
	if summary.Image != nil || summary.DB.From != dbSource || summary.DB.Digest != dbDigest ||
		summary.DB.Built != built.UTC().Format(time.RFC3339) || !summary.DB.Stale {
		t.Fatalf("unexpected directory scan summary: %+v", summary)
	}
	checkWorkspaceEmpty(t, temp)

	stdout, stderr, code = runWorker(t, args...)
	if code != 0 || stderr != "" {
		t.Fatalf("scan-dir returned %d, stderr %q", code, stderr)
	}
	checkScan(t, stdout, "")
	checkWorkspaceEmpty(t, temp)

	stdout, stderr, code = runWorker(t, append(slices.Clone(args),
		"--db-dir", filepath.Join(dbDir, "missing"), "--emit-packages")...)
	if code == 0 || !strings.Contains(stderr, "match vulnerabilities") {
		t.Fatalf("scan-dir with missing database returned %d, stderr %q", code, stderr)
	}
	events := scanEvents(t, stdout)
	if len(events) != 3 || events[0].Type != "package" || events[0].Package == nil ||
		events[2].Type != "error" || !strings.Contains(events[2].Error, "match vulnerabilities") {
		t.Fatalf("expected package, inventory completion, and error event from failed scan, got %+v", events)
	}
	checkInventory(t, events[1], 1)
	checkWorkspaceEmpty(t, temp)
}

func TestScanImage(t *testing.T) {
	dbDir, _ := newDatabase(t)
	temp, ref := t.TempDir(), makeDockerArchive(t)
	var stdout, stderr bytes.Buffer
	writer := io.MultiWriter(&stdout, writerFunc(func(p []byte) (int, error) {
		roots, err := filepath.Glob(filepath.Join(temp, "*", "rootfs"))
		if err != nil || len(roots) != 0 {
			t.Errorf("image files still present when emitting events: %v, %v", roots, err)
		}
		if bytes.Contains(p, []byte(`"type":"inventory_completed"`)) {
			if _, err := os.Stat(filepath.Join(dbDir, ".update.lock")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("matching started before inventory completion was flushed: %v", err)
			}
		}
		return len(p), nil
	}))
	code := run(t.Context(), []string{"scan-image", "--ref", ref, "--db-dir", dbDir,
		"--temp-dir", temp, "--emit-packages"}, writer, &stderr)
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("scan-image returned %d, stderr %q", code, stderr.String())
	}
	summary := checkScan(t, stdout.String(), "/"+packagePath)
	image := summary.Image
	if image == nil || image.RequestedReference != ref || image.Platform != "linux/"+runtime.GOARCH ||
		!strings.HasPrefix(image.VerifiedDigest, "sha256:") || !strings.HasPrefix(image.ConfigDigest, "sha256:") {
		t.Fatalf("unexpected image identity: %+v", image)
	}
	if summary.DB.From != dbSource || summary.DB.Digest != dbDigest || summary.DB.Stale {
		t.Fatalf("unexpected image database status: %+v", summary.DB)
	}
	checkWorkspaceEmpty(t, temp)

	output, diagnostic, code := runWorker(t, "scan-image", "--ref", ref, "--db-dir", dbDir,
		"--platform", "registry-secret", "--temp-dir", temp)
	wantError := "extract image failed"
	wantStdout := `{"type":"error","error":"` + wantError + `"}` + "\n"
	if code == 0 || output != wantStdout || diagnostic != wantError+"\n" {
		t.Fatalf("scan-image with invalid platform returned %d, stdout %q, stderr %q", code, output, diagnostic)
	}
	checkWorkspaceEmpty(t, temp)
}

func TestScanImageExtractionLimit(t *testing.T) {
	temp, ref := t.TempDir(), makeDockerArchive(t)
	for _, tc := range []struct {
		limit      string
		wantStdout string
		wantStderr string
	}{
		{"1", `{"type":"error","error":"extract image: image exceeds maximum extracted bytes"}` + "\n", "extract image: image exceeds maximum extracted bytes\n"},
		{"0", "", "--max-extract-bytes must be greater than zero\n"},
		{"-1", "", "--max-extract-bytes must be greater than zero\n"},
	} {
		t.Run(tc.limit, func(t *testing.T) {
			stdout, stderr, code := runWorker(t, "scan-image", "--ref", ref, "--catalog-only",
				"--temp-dir", temp, "--max-extract-bytes", tc.limit)
			if code == 0 || stdout != tc.wantStdout || stderr != tc.wantStderr {
				t.Fatalf("scan-image returned %d, stdout %q, stderr %q", code, stdout, stderr)
			}
			checkWorkspaceEmpty(t, temp)
		})
	}
}

func TestCatalogOnly(t *testing.T) {
	root, temp := t.TempDir(), t.TempDir()
	putFile(t, filepath.Join(root, packagePath), packageJSON)
	ref := makeDockerArchive(t)
	for _, tc := range []struct {
		args         []string
		emitPackages bool
	}{
		{[]string{"scan-dir", "--root", root}, true},
		{[]string{"scan-image", "--ref", ref}, false},
	} {
		t.Run(tc.args[0], func(t *testing.T) {
			stdout, stderr, code := runWorker(t, tc.args...)
			if code == 0 || stdout != "" || stderr != "--db-dir is required\n" {
				t.Fatalf("scan without database returned %d, stdout %q, stderr %q", code, stdout, stderr)
			}
			args := append(slices.Clone(tc.args), "--catalog-only", "--temp-dir", temp,
				fmt.Sprintf("--emit-packages=%t", tc.emitPackages))
			stdout, stderr, code = runWorker(t, args...)
			if code != 0 || stderr != "" {
				t.Fatalf("catalog-only scan returned %d, stderr %q", code, stderr)
			}
			events := scanEvents(t, stdout)
			if tc.emitPackages {
				if len(events) == 0 || events[0].Type != "package" || events[0].Package == nil {
					t.Fatalf("expected package event, got %+v", events)
				}
				events = events[1:]
			}
			if len(events) != 1 {
				t.Fatalf("expected only inventory completion, got %+v", events)
			}
			checkInventory(t, events[0], 1)
			checkWorkspaceEmpty(t, temp)
		})
	}
}

func TestDBStatus(t *testing.T) {
	dbDir, built := newDatabase(t)
	stdout, stderr, code := runWorker(t, "db-status", "--db-dir", dbDir)
	if code != 0 || stderr != "" {
		t.Fatalf("db-status returned %d, stderr %q", code, stderr)
	}
	var status protocol.DBStatus
	if err := json.Unmarshal([]byte(stdout), &status); err != nil {
		t.Fatal(err)
	}
	if !status.Valid || status.Stale || status.SchemaVersion != dbSchemaVersion ||
		status.Built != built.UTC().Format(time.RFC3339) || status.From != dbSource || status.Digest != dbDigest ||
		status.RefreshedAt.IsZero() {
		t.Fatalf("unexpected database status: %+v", status)
	}

	stdout, stderr, code = runWorker(t, "db-status", "--db-dir", filepath.Join(dbDir, "missing"))
	if code == 0 || stdout != "" || !strings.Contains(stderr, "read database status") {
		t.Fatalf("db-status with missing database returned %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestDBUpdate(t *testing.T) {
	fixture, built := newDatabase(t)
	database, err := os.ReadFile(filepath.Join(fixture, "6", v6.VulnerabilityDBFileName))
	if err != nil {
		t.Fatal(err)
	}
	body := makeDBArchive(t, database)
	checksum := fmt.Sprintf("sha256:%x", sha256.Sum256(body))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/listing.json":
			json.NewEncoder(w).Encode(map[string]any{
				"schemaVersion": dbSchemaVersion,
				"built":         built,
				"path":          "database.tar.zst",
				"checksum":      checksum,
			})
		case "/database.tar.zst":
			w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	dbDir := filepath.Join(t.TempDir(), "cache")
	for _, updated := range []bool{true, false} {
		stdout, stderr, code := runWorker(t, "db-update", "--db-dir", dbDir,
			"--listing-url", server.URL+"/listing.json", "--max-age", "1h")
		if code != 0 || stderr != "" {
			t.Fatalf("db-update returned %d, stderr %q", code, stderr)
		}
		result := readUpdate(t, stdout)
		if result.Updated != updated || !result.Status.Valid || !result.Status.Stale ||
			result.Status.Checksum != checksum || result.Status.Digest == "" || result.Status.RefreshError != "" {
			t.Fatalf("unexpected database update result: %+v", result)
		}
	}

	stdout, stderr, code := runWorker(t, "db-update", "--db-dir", dbDir,
		"--listing-url", "http://user:registry-secret@%invalid/?token=listing-secret")
	if code == 0 || stderr != "update database failed\n" {
		t.Fatalf("db-update with invalid URL returned %d, stderr %q", code, stderr)
	}
	result := readUpdate(t, stdout)
	if result.Updated || !result.Status.Valid || result.Status.RefreshError != strings.TrimSpace(stderr) {
		t.Fatalf("unexpected failed update result: %+v", result)
	}
}

func TestInvalidFlagsAreSanitized(t *testing.T) {
	stdout, stderr, code := runWorker(t, "scan-image", "--timeout", "credential-value")
	if code == 0 || stdout != "" || stderr != "scan-image: invalid flags\n" {
		t.Fatalf("invalid flags returned %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func runWorker(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, diagnostics bytes.Buffer
	code = run(t.Context(), args, &out, &diagnostics)
	return out.String(), diagnostics.String(), code
}

func scanEvents(t *testing.T, stdout string) []protocol.WorkerEvent {
	t.Helper()
	if stdout != "" && !strings.HasSuffix(stdout, "\n") {
		t.Fatalf("unterminated scan output: %q", stdout)
	}
	var events []protocol.WorkerEvent
	scanner := bufio.NewScanner(strings.NewReader(stdout))
	for scanner.Scan() {
		var event protocol.WorkerEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatalf("decode event %q: %v", scanner.Text(), err)
		}
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}

func checkScan(t *testing.T, stdout, wantPath string) *protocol.ScanSummary {
	t.Helper()
	events := scanEvents(t, stdout)
	if wantPath != "" {
		if len(events) < 2 || events[0].Type != "package" || events[0].Package == nil {
			t.Fatalf("expected a package event first, got %+v", events)
		}
		pkg := events[0].Package
		if pkg.Name != "test-package" || pkg.Version != "1.0.0" || !slices.Contains(pkg.Paths, wantPath) {
			t.Fatalf("unexpected package: %+v", pkg)
		}
		checkInventory(t, events[1], 1)
		events = events[2:]
	}
	if len(events) != 2 || events[0].Type != "finding" || events[0].Finding == nil ||
		events[1].Type != "summary" || events[1].Summary == nil {
		t.Fatalf("expected one finding followed by a summary, got %+v", events)
	}
	finding := events[0].Finding
	if finding.VulnerabilityID != "GHSA-test" || finding.Package.Name != "test-package" ||
		!slices.Equal(finding.FixVersions, []string{"2.0.0"}) {
		t.Fatalf("unexpected finding: %+v", finding)
	}
	summary := events[1].Summary
	if summary.PackageCount != 1 || summary.FindingCount != 1 || summary.FixAvailableCount != 1 ||
		summary.SeverityCounts["high"] != 1 || summary.DurationSeconds <= 0 ||
		!summary.DB.Valid || summary.DB.AgeHours <= 0 || summary.DB.SchemaVersion != dbSchemaVersion {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	return summary
}

func checkInventory(t *testing.T, event protocol.WorkerEvent, count int) {
	t.Helper()
	if event.Type != "inventory_completed" || event.Inventory == nil || event.Inventory.PackageCount != count {
		t.Fatalf("expected inventory completion with %d packages, got %+v", count, event)
	}
}

func readUpdate(t *testing.T, stdout string) updateResult {
	t.Helper()
	var result updateResult
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func newDatabase(t *testing.T) (string, time.Time) {
	t.Helper()
	cache := t.TempDir()
	dir := filepath.Join(cache, "6")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := v6.NewWriter(v6.Config{DBDirPath: dir, CacheSizeKiB: 1024})
	if err != nil {
		t.Fatal(err)
	}
	advisory := &v6.VulnerabilityHandle{
		Name:     "GHSA-test",
		Status:   v6.VulnerabilityActive,
		Provider: &v6.Provider{ID: "github"},
		BlobValue: &v6.VulnerabilityBlob{
			ID:         "GHSA-test",
			Severities: []v6.Severity{{Scheme: v6.SeveritySchemeCHML, Value: "high"}},
		},
	}
	if err := db.AddVulnerabilities(advisory); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.AddAffectedPackages(&v6.AffectedPackageHandle{
		VulnerabilityID: advisory.ID,
		Package:         &v6.Package{Name: "test-package", Ecosystem: "npm"},
		BlobValue: &v6.PackageBlob{Ranges: []v6.Range{{
			Version: v6.Version{Type: "semver", Constraint: "< 2.0.0"},
			Fix:     &v6.Fix{Version: "2.0.0", State: v6.FixedStatus},
		}}},
	}); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := v6.Hydrater()(dir); err != nil {
		t.Fatal(err)
	}
	built := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	sqlite, err := sql.Open("sqlite", filepath.Join(dir, v6.VulnerabilityDBFileName))
	if err != nil {
		t.Fatal(err)
	}
	_, err = sqlite.Exec("UPDATE db_metadata SET build_timestamp = ?", built)
	if err := errors.Join(err, sqlite.Close()); err != nil {
		t.Fatal(err)
	}
	putFile(t, filepath.Join(dir, v6.ImportMetadataFileName), fmt.Sprintf(`{"source":%q,"digest":%q}`, dbSource, dbDigest))
	return cache, built
}

func makeDockerArchive(t *testing.T) string {
	t.Helper()
	var contents bytes.Buffer
	writeTar(t, &contents, packagePath, []byte(packageJSON))
	layer, err := tarball.LayerFromReader(&contents)
	if err != nil {
		t.Fatal(err)
	}
	image, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatal(err)
	}
	config, err := image.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	config.OS, config.Architecture = "linux", runtime.GOARCH
	image, err = mutate.ConfigFile(image, config)
	if err != nil {
		t.Fatal(err)
	}
	tag, err := name.NewTag("test:fixture")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "image.tar")
	if err := tarball.WriteToFile(path, tag, image); err != nil {
		t.Fatal(err)
	}
	return "docker-archive:" + path
}

func makeDBArchive(t *testing.T, database []byte) []byte {
	t.Helper()
	var body bytes.Buffer
	compressed, err := zstd.NewWriter(&body, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	writeTar(t, compressed, v6.VulnerabilityDBFileName, database)
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	return body.Bytes()
}

func writeTar(t *testing.T, out io.Writer, name string, body []byte) {
	t.Helper()
	archive := tar.NewWriter(out)
	if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
}

func putFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func checkWorkspaceEmpty(t *testing.T, temp string) {
	t.Helper()
	entries, err := os.ReadDir(temp)
	if err != nil || len(entries) != 0 {
		t.Fatalf("scan workspace left behind: %v, %v", entries, err)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
