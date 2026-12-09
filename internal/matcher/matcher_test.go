package matcher

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/klauspost/compress/zstd"
	"github.com/opf/recense/internal/protocol"
	"github.com/opf/recense/internal/vulndb"
)

func TestCountFinding(t *testing.T) {
	summary := newSummary(4, protocol.DBStatus{})
	for _, finding := range []protocol.FindingRecord{
		{VulnerabilitySeverity: "Critical", FixVersions: []string{"2", "3"}},
		{VulnerabilitySeverity: "HIGH", FixState: "not-fixed", FixVersions: []string{"2"}},
		{VulnerabilitySeverity: "Medium", FixState: "fixed"},
		{VulnerabilitySeverity: "low", FixVersions: []string{}},
		{VulnerabilitySeverity: "Negligible"},
		{VulnerabilitySeverity: "Unknown"},
		{VulnerabilitySeverity: ""},
		{VulnerabilitySeverity: "unrecognized"},
	} {
		countFinding(summary, finding)
	}
	want := map[string]int{"critical": 1, "high": 1, "medium": 1, "low": 1, "negligible": 1, "unknown": 3}
	if !maps.Equal(summary.SeverityCounts, want) || summary.FindingCount != 8 || summary.FixAvailableCount != 2 {
		t.Fatalf("unexpected summary %+v", summary)
	}
}

func TestReadDBStatus(t *testing.T) {
	dir := t.TempDir()
	built := time.Date(2026, 12, 8, 1, 21, 22, 0, time.FixedZone("CET", 3600))
	reader := metadataReader{BuildTimestamp: &built, Model: 6, Revision: 1, Addition: 10}
	want := protocol.DBStatus{SchemaVersion: "v6.1.10", Built: "2026-12-08T00:21:22Z", Valid: true}

	status, err := readDBStatus(reader, dir)
	if err != nil || status != want {
		t.Fatalf("readDBStatus without import = %+v, %v, want %+v", status, err, want)
	}
	path := filepath.Join(dir, v6.ImportMetadataFileName)
	writeTestFile(t, path, `{"digest":"xxh64:1234","source":"https://example.test/db.tar.zst","client_version":"v6.0.0"}`)
	want.Digest = "xxh64:1234"
	want.From = "https://example.test/db.tar.zst"
	status, err = readDBStatus(reader, dir)
	if err != nil || status != want {
		t.Fatalf("readDBStatus with import = %+v, %v, want %+v", status, err, want)
	}
	writeTestFile(t, path, `{"digest":`)
	if _, err := readDBStatus(reader, dir); err == nil {
		t.Fatal("expected invalid import metadata to return an error")
	}
	reader.BuildTimestamp = nil
	if _, err := readDBStatus(reader, dir); err == nil {
		t.Fatal("expected missing build timestamp to return an error")
	}
}

type metadataReader v6.DBMetadata

func (r metadataReader) GetDBMetadata() (*v6.DBMetadata, error) {
	metadata := v6.DBMetadata(r)
	return &metadata, nil
}

func TestMatchSBOMInputErrors(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "cache")
	db := filepath.Join(cache, "6")
	if err := os.MkdirAll(db, 0700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(db, v6.VulnerabilityDBFileName), "corrupt DB")
	for _, tc := range []struct {
		name, dbDir, sbom, want string
		missing                 bool
	}{
		{name: "missing DB", dbDir: dir, sbom: testSBOM("[]"), want: "vulnerability.db", missing: true},
		{name: "missing SBOM", dbDir: cache, want: "read SBOM", missing: true},
		{name: "corrupt SBOM", dbDir: cache, sbom: `{"artifacts":[`, want: "read SBOM"},
		{name: "missing artifacts", dbDir: cache, sbom: `{"artifacts":null}`, want: "missing artifacts"},
		{name: "corrupt DB", dbDir: cache, sbom: testSBOM("[]"), want: "open Grype database"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name+".json")
			if tc.sbom != "" {
				writeTestFile(t, path, tc.sbom)
			}
			temp := t.TempDir()
			got, err := MatchSBOM(t.Context(), Options{SBOMPath: path, DBDir: tc.dbDir, TempDir: temp}, func(protocol.FindingRecord) error {
				t.Fatal("emitted a finding with invalid input")
				return nil
			})
			if got != nil || err == nil || !strings.Contains(err.Error(), tc.want) || (tc.missing && !errors.Is(err, os.ErrNotExist)) {
				t.Fatalf("MatchSBOM = %+v, %v, want an error containing %q", got, err, tc.want)
			}
			assertEmptyDir(t, temp)
		})
	}
}

func writeMatchDatabase(t *testing.T, dbDir, advisoryID string) time.Time {
	t.Helper()
	if err := os.Mkdir(dbDir, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := v6.NewWriter(v6.Config{DBDirPath: dbDir, CacheSizeKiB: 1024})
	if err != nil {
		t.Fatal(err)
	}
	advisory := &v6.VulnerabilityHandle{
		Name:     advisoryID,
		Status:   v6.VulnerabilityActive,
		Provider: &v6.Provider{ID: "github"},
		BlobValue: &v6.VulnerabilityBlob{
			ID:         advisoryID,
			Severities: []v6.Severity{{Scheme: v6.SeveritySchemeCHML, Value: "high"}},
		},
	}
	if err := db.AddVulnerabilities(advisory); err != nil {
		_ = db.Close()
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
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	// Pin a deterministic past build timestamp so Grype's Round(time.Second) cannot
	// produce a future timestamp and make staleness checks flaky.
	built := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	sqlDB, err := sql.Open("sqlite", filepath.Join(dbDir, v6.VulnerabilityDBFileName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.Exec("UPDATE db_metadata SET build_timestamp = ?", built); err != nil {
		_ = sqlDB.Close()
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	if err := v6.Hydrater()(dbDir); err != nil {
		t.Fatal(err)
	}
	return built
}

func writeMatchSBOM(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sbom.json")
	writeTestFile(t, path, testSBOM(`[{
		"id":"test-id","name":"test-package","version":"1.0.0","type":"npm","language":"javascript",
		"purl":"pkg:npm/test-package@1.0.0","locations":[{"path":"/z"},{"path":"/a"}]
	}]`))
	return path
}

func TestMatchSBOM(t *testing.T) {
	dir := t.TempDir()
	dbDir := filepath.Join(dir, "6")
	writeMatchDatabase(t, dbDir, "GHSA-test")
	writeTestFile(t, filepath.Join(dbDir, v6.ImportMetadataFileName), `{"source":"https://example.test/db.tar.zst"}`)
	opts := Options{SBOMPath: writeMatchSBOM(t), DBDir: dir, TempDir: t.TempDir()}
	var findings []protocol.FindingRecord
	summary, err := MatchSBOM(t.Context(), opts, func(finding protocol.FindingRecord) error {
		findings = append(findings, finding)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	finding := findings[0]
	if finding.VulnerabilityID != "GHSA-test" || finding.FixState != "fixed" ||
		!slices.Equal(finding.FixVersions, []string{"2.0.0"}) || !slices.Equal(finding.Package.Paths, []string{"/a", "/z"}) {
		t.Fatalf("unexpected finding %+v", finding)
	}
	if summary.PackageCount != 1 || summary.FindingCount != 1 || summary.FixAvailableCount != 1 ||
		summary.SeverityCounts["high"] != 1 || summary.ScannerName != protocol.ScannerName ||
		summary.ScannerVersion != protocol.ScannerVersion || !summary.DB.Valid || summary.DB.Stale || summary.DurationSeconds <= 0 {
		t.Fatalf("unexpected summary %+v", summary)
	}
	assertEmptyDir(t, opts.TempDir)

	emitErr := errors.New("stop emitting")
	if summary, err := MatchSBOM(t.Context(), opts, func(protocol.FindingRecord) error { return emitErr }); summary != nil || !errors.Is(err, emitErr) {
		t.Fatalf("MatchSBOM = %+v, %v, want callback error", summary, err)
	}
	assertEmptyDir(t, opts.TempDir)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	summary, err = MatchSBOM(ctx, opts, func(protocol.FindingRecord) error {
		cancel()
		return nil
	})
	if summary != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("MatchSBOM = %+v, %v, want context cancellation", summary, err)
	}
	assertEmptyDir(t, opts.TempDir)
}

func TestMatchSBOMKeepsDatabaseProvenanceDuringUpdate(t *testing.T) {
	mux := http.NewServeMux()
	secondListing := make(chan struct{})
	for _, id := range []string{"original", "replacement"} {
		dir := filepath.Join(t.TempDir(), "6")
		built := writeMatchDatabase(t, dir, "GHSA-"+id)
		archive := matchDatabaseArchive(t, dir)
		checksum := fmt.Sprintf("sha256:%x", sha256.Sum256(archive))
		mux.HandleFunc("/"+id+"/listing.json", func(w http.ResponseWriter, _ *http.Request) {
			if id == "replacement" {
				close(secondListing)
			}
			json.NewEncoder(w).Encode(map[string]any{
				"schemaVersion": fmt.Sprintf("v%d.%d.%d", v6.ModelVersion, v6.Revision, v6.Addition),
				"built":         built,
				"path":          "database.tar.zst",
				"checksum":      checksum,
			})
		})
		mux.HandleFunc("/"+id+"/database.tar.zst", func(w http.ResponseWriter, _ *http.Request) {
			w.Write(archive)
		})
	}
	server := httptest.NewServer(mux)
	defer server.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	opts := Options{SBOMPath: writeMatchSBOM(t), DBDir: t.TempDir(), TempDir: t.TempDir(), MaxAge: time.Nanosecond}
	cfg := vulndb.UpdateConfig{CacheDir: opts.DBDir, ListingURL: server.URL + "/original/listing.json", MaxAge: opts.MaxAge}
	_, updated, err := vulndb.Update(ctx, cfg)
	if err != nil || !updated {
		t.Fatalf("install original database: updated=%v, err=%v", updated, err)
	}
	initial, err := vulndb.Status(opts.DBDir, opts.MaxAge, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	type matchResult struct {
		summary *protocol.ScanSummary
		err     error
	}
	emitted := make(chan protocol.FindingRecord, 1)
	resume := make(chan struct{})
	matched := make(chan matchResult, 1)
	go func() {
		summary, err := MatchSBOM(ctx, opts, func(finding protocol.FindingRecord) error {
			select {
			case emitted <- finding:
			case <-ctx.Done():
				return ctx.Err()
			}
			select {
			case <-resume:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		matched <- matchResult{summary, err}
	}()
	select {
	case finding := <-emitted:
		if finding.VulnerabilityID != "GHSA-original" {
			t.Fatalf("unexpected finding from original database: %+v", finding)
		}
	case result := <-matched:
		t.Fatalf("matching returned before emitting a finding: %+v", result)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	cfg.ListingURL = server.URL + "/replacement/listing.json"
	type updateResult struct {
		status  protocol.DBStatus
		updated bool
		err     error
	}
	started, refreshed := make(chan struct{}), make(chan updateResult, 1)
	go func() {
		close(started)
		status, updated, err := vulndb.Update(ctx, cfg)
		refreshed <- updateResult{status, updated, err}
	}()
	<-started
	select {
	case <-secondListing:
		t.Fatal("update fetched a listing before matching finished")
	case result := <-refreshed:
		t.Fatalf("update returned before matching finished: %+v", result)
	case <-time.After(150 * time.Millisecond):
	}
	close(resume)

	result := <-matched
	if result.err != nil || result.summary == nil || result.summary.FindingCount != 1 {
		t.Fatalf("match against original database: %+v", result)
	}
	initial.AgeHours = result.summary.DB.AgeHours
	if result.summary.DB != initial || !result.summary.DB.Stale {
		t.Fatalf("match reported database %+v, want %+v", result.summary.DB, initial)
	}

	refresh := <-refreshed
	if refresh.err != nil || !refresh.updated || refresh.status.Digest == initial.Digest ||
		refresh.status.Checksum == initial.Checksum || refresh.status.From == initial.From {
		t.Fatalf("install replacement database: %+v", refresh)
	}
}

func matchDatabaseArchive(t *testing.T, dir string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, v6.VulnerabilityDBFileName))
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	compressed, err := zstd.NewWriter(&body, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	archive := tar.NewWriter(compressed)
	if err := archive.WriteHeader(&tar.Header{Name: v6.VulnerabilityDBFileName, Mode: 0o644, Size: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(archive.Close(), compressed.Close()); err != nil {
		t.Fatal(err)
	}
	return body.Bytes()
}

func TestReplayCandidatesSuppressesOwnedFindingsAndMergesDuplicates(t *testing.T) {
	owner := pkg.Package{ID: "owner", Name: "parent"}
	child := pkg.Package{
		ID: "child", Name: "child",
		Locations: file.NewLocationSet(file.NewLocation("/z"), file.NewLocation("/a")),
		RelatedPackages: map[artifact.RelationshipType][]*pkg.Package{
			artifact.OwnershipByFileOverlapRelationship: {&owner},
		},
	}
	packages := []pkg.Package{child, owner}
	var input bytes.Buffer
	encoder := json.NewEncoder(&input)
	for _, c := range []candidate{
		{PackageIndex: 0, ID: "GHSA-drop", Namespace: "github:language:javascript", Aliases: []string{"CVE-owner"}},
		{PackageIndex: 0, ID: "GHSA-keep", Namespace: "github:language:javascript", FixState: vulnerability.FixStateNotFixed, FixVersions: []string{"3", "2"}, Types: []match.Type{match.CPEMatch}, Severity: new("Low")},
		{PackageIndex: 0, ID: "GHSA-keep", Namespace: "github:language:javascript", FixState: vulnerability.FixStateFixed, FixVersions: []string{"2", "1"}, Types: []match.Type{match.ExactDirectMatch}, Severity: new("High")},
		{PackageIndex: 1, ID: "CVE-owner", Namespace: "distro"},
	} {
		if err := encoder.Encode(c); err != nil {
			t.Fatal(err)
		}
	}
	filter := newIgnoreIndex()
	rule := match.IgnoreRelatedPackage{
		RelationshipType: artifact.OwnershipByFileOverlapRelationship,
		RelatedPackageID: owner.ID,
		VulnerabilityID:  "CVE-owner",
	}
	filter.add(rule)
	filter.add(rule)
	var findings []protocol.FindingRecord
	if err := replayCandidates(t.Context(), &input, packages, &packageStore{}, filter, func(finding protocol.FindingRecord) error {
		findings = append(findings, finding)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("unexpected findings %+v", findings)
	}
	childFinding, ownerFinding := findings[0], findings[1]
	if childFinding.VulnerabilityID != "GHSA-keep" || childFinding.VulnerabilitySeverity != "High" ||
		childFinding.FixState != "fixed" || !reflect.DeepEqual(childFinding.FixVersions, []string{"1", "2", "3"}) ||
		!reflect.DeepEqual(childFinding.Package.Paths, []string{"/a", "/z"}) {
		t.Fatalf("unexpected child finding %+v", childFinding)
	}
	if ownerFinding.VulnerabilityID != "CVE-owner" || !reflect.DeepEqual(ownerFinding.Package.Paths, []string{}) ||
		!reflect.DeepEqual(ownerFinding.FixVersions, []string{}) {
		t.Fatalf("unexpected owner finding %+v", ownerFinding)
	}
}

func TestAdvisoryPartitionKeepsTransitiveAliasesTogether(t *testing.T) {
	groups := advisoryGroups{names: make(map[string]int), records: make(map[v6.ID]int)}
	add := func(id v6.ID, name string, aliases ...string) {
		v := vulnerability.Vulnerability{Reference: vulnerability.Reference{ID: name, Internal: &v6.VulnerabilityHandle{ID: id}}}
		for _, alias := range aliases {
			v.RelatedVulnerabilities = append(v.RelatedVulnerabilities, vulnerability.Reference{ID: alias})
		}
		groups.add(v)
	}
	add(1, "GHSA-one", "CVE-one")
	for id := v6.ID(2); id <= 768; id++ {
		add(id, fmt.Sprintf("separate-%d", id))
	}
	add(769, "CVE-two", "CVE-one")
	add(770, "GHSA-two", "CVE-two")
	buckets, count := groups.partition()
	if count != 2 || buckets[1] != buckets[769] || buckets[1] != buckets[770] || buckets[1] == buckets[2] {
		t.Fatalf("got %d batches with alias buckets %d/%d/%d and separate bucket %d", count, buckets[1], buckets[769], buckets[770], buckets[2])
	}
}

func testSBOM(artifacts string) string {
	return `{"artifacts":` + artifacts + `,"schema":{"version":"16.1.12","url":"https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-16.1.12.json"}}`
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected an empty temp directory, got %v, %v", entries, err)
	}
}
