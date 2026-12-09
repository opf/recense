package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/opf/recense/internal/k8s"
	"github.com/opf/recense/internal/protocol"
)

const (
	requestedDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	verifiedDigest  = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	repository      = "registry.example/app"
	requestedRef    = repository + "@" + requestedDigest
)

func writeFixture(t *testing.T, path, value string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), mode); err != nil {
		t.Fatal(err)
	}
}

func fixtureHost(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for path, value := range map[string]string{
		"usr/lib/os-release":        "ID=ubuntu\nNAME=\"Ubuntu Linux\"\nVERSION_ID=\"24.04\"\n",
		"etc/machine-id":            "machine-123\n",
		"etc/hostname":              "worker-1\n",
		"proc/sys/kernel/osrelease": "6.8.0-test\n",
	} {
		writeFixture(t, filepath.Join(root, path), value, 0600)
	}
	return root
}

func TestHostInventoryUsesMountedHost(t *testing.T) {
	root := fixtureHost(t)
	if err := os.Symlink("/usr/lib/os-release", filepath.Join(root, "etc/os-release")); err != nil {
		t.Fatal(err)
	}
	assertHost := func(want any) {
		t.Helper()
		event, err := hostInventory(Config{Root: root})
		if err != nil {
			t.Fatal(err)
		}
		if event["host.id"] != "machine-123" || event["recense.host.kernel.release"] != "6.8.0-test" ||
			event["recense.host.os.name"] != "Ubuntu Linux" || event["recense.host.os.version"] != "24.04" {
			t.Fatalf("wrong host: %#v", event)
		}
		got, present := event["recense.host.reboot_required"]
		if present != (want != nil) || got != want {
			t.Fatalf("reboot_required = %v (present %v), want %v", got, present, want)
		}
	}
	assertHost(nil)
	run := filepath.Join(root, "run")
	writeFixture(t, run, "", 0600)
	assertHost(nil)
	if err := os.Remove(run); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(run, 0700); err != nil {
		t.Fatal(err)
	}
	assertHost(false)
	writeFixture(t, filepath.Join(run, "reboot-required"), "", 0600)
	assertHost(true)
	if got := checkUpdates(t.Context(), Config{Root: root}); got["recense.status"] != "unsupported" {
		t.Fatalf("queried agent OS: %#v", got)
	}
}

func events(t *testing.T, b *bytes.Buffer) []Event {
	t.Helper()
	var rows []Event
	for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		if line != "" {
			var event Event
			if err := json.Unmarshal([]byte(line), &event); err != nil {
				t.Fatal(err)
			}
			rows = append(rows, event)
		}
	}
	return rows
}

func jsonLine(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data) + "\n"
}

func fixtureDB() protocol.DBStatus {
	now := time.Now().UTC()
	return protocol.DBStatus{
		Valid: true, Digest: "db-digest", SchemaVersion: "v6.1.10",
		Built: now.Add(-time.Hour).Format(time.RFC3339), RefreshedAt: now,
	}
}

func fixtureScan(t *testing.T, image bool, db protocol.DBStatus) string {
	t.Helper()
	pkg := protocol.PackageRecord{
		ID: "pkg1", Name: "openssl", Version: "1.0", Type: "deb", PURL: "pkg:deb/ubuntu/openssl@1.0",
		Paths: []string{"/var/lib/dpkg/status"},
	}
	safe := protocol.PackageRecord{ID: "pkg2", Name: "safe-package", Version: "2.0", Type: "deb"}
	fixed := protocol.FindingRecord{
		Package: pkg, VulnerabilityID: "TEST-001", VulnerabilityNamespace: "ubuntu:test",
		VulnerabilitySeverity: "High", FixState: "fixed", FixVersions: []string{"1.1"},
	}
	unfixed := protocol.FindingRecord{
		Package: safe, VulnerabilityID: "TEST-002", VulnerabilityNamespace: "ubuntu:test",
		VulnerabilitySeverity: "Low", FixState: "not-fixed",
	}
	summary := &protocol.ScanSummary{
		PackageCount: 2, FindingCount: 2, FixAvailableCount: 1, SeverityCounts: map[string]int{"high": 1, "low": 1},
		ScannerName: protocol.ScannerName, ScannerVersion: protocol.ScannerVersion, DB: db,
	}
	if image {
		summary.Image = &protocol.ImageIdentity{VerifiedDigest: verifiedDigest}
	}
	var report strings.Builder
	for _, record := range []protocol.WorkerEvent{
		{Type: "package", Package: &pkg}, {Type: "package", Package: &safe},
		{Type: "finding", Finding: &fixed}, {Type: "finding", Finding: &unfixed}, {Type: "summary", Summary: summary},
	} {
		report.WriteString(jsonLine(t, record))
	}
	return report.String()
}

func withInventoryCompletion(t *testing.T, report string) string {
	t.Helper()
	packages, findings, ok := strings.Cut(report, `{"type":"finding"`)
	if !ok {
		t.Fatal("fixture is missing finding records")
	}
	return packages + jsonLine(t, protocol.WorkerEvent{
		Type: "inventory_completed", Inventory: &protocol.InventorySummary{PackageCount: 2},
	}) + `{"type":"finding"` + findings
}

func scriptWorker(t *testing.T, path, script string) string {
	t.Helper()
	writeFixture(t, path, "#!/bin/sh\nset -eu\n"+script, 0700)
	return path
}

func fixtureWorker(t *testing.T, db protocol.DBStatus) string {
	t.Helper()
	dir := t.TempDir()
	writeFixture(t, filepath.Join(dir, "db"), jsonLine(t, db), 0600)
	writeFixture(t, filepath.Join(dir, "host"), withInventoryCompletion(t, fixtureScan(t, false, db)), 0600)
	writeFixture(t, filepath.Join(dir, "image"), withInventoryCompletion(t, fixtureScan(t, true, db)), 0600)
	return scriptWorker(t, filepath.Join(dir, "recense-worker"), `
cd "${0%/*}"
printf '%s\n' "$*" >> calls
case "$1" in
db-status)
	cat db
	;;
db-update)
	if [ -f refresh-fails ]; then
		echo 'registry-token-secret' >&2
		exit 7
	fi
	if [ -f next-db ]; then cp next-db db; fi
	;;
scan-dir|scan-image)
	report=host
	if [ "$1" = scan-image ]; then report=image; fi
	case "$*" in
	*--catalog-only=true*--emit-packages=true*) sed -n '/^{"type":"package"/p; /^{"type":"inventory_completed"/p' "$report" ;;
	*--emit-packages=false*) sed '/^{"type":"package"/d; /^{"type":"inventory_completed"/d' "$report" ;;
	*--emit-packages=true*) cat "$report" ;;
	*) exit 12 ;;
	esac
	;;
*) exit 10 ;;
esac
`)
}

func collectionConfig(t *testing.T, worker string) Config {
	t.Helper()
	c := DefaultConfig()
	c.Root = fixtureHost(t)
	dir := t.TempDir()
	c.CacheDir, c.StateFile, c.Output = filepath.Join(dir, "cache"), filepath.Join(dir, "state"), filepath.Join(dir, "events.jsonl")
	c.TempDir = dir
	c.Worker, c.Runtime, c.Once, c.Timeout = worker, "none", true, 5*time.Second
	c.Version, c.Environment, c.Cluster = "test", "prod", "fixture-cluster"
	return c
}

func discoverFixture(t *testing.T, refs ...string) k8s.Config {
	t.Helper()
	token := filepath.Join(t.TempDir(), "token")
	writeFixture(t, token, "fixture-token\n", 0600)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/pods" || r.URL.Query().Get("fieldSelector") != "spec.nodeName=worker-1" ||
			r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Errorf("unexpected discovery request: %s %s", r.Method, r.URL)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var pods []map[string]any
		for i, ref := range refs {
			imageID := "sha256:config"
			if ref != "" {
				imageID = "docker-pullable://" + ref
			}
			pods = append(pods, map[string]any{
				"metadata": map[string]string{"name": fmt.Sprintf("app-%d", i), "namespace": "production", "uid": fmt.Sprintf("pod-%d", i)},
				"status": map[string]any{"containerStatuses": []map[string]any{{
					"name": "app", "image": repository + ":tag", "imageID": imageID,
					"containerID": fmt.Sprintf("containerd://c%d", i), "state": map[string]any{"running": struct{}{}},
				}}},
			})
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"items": pods}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	return k8s.Config{APIServer: server.URL, HTTPClient: server.Client(), TokenFile: token}
}

func runCollection(t *testing.T, c Config) ([]Event, error) {
	t.Helper()
	if err := os.Remove(c.Output); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	err := Run(t.Context(), c)
	data, readErr := os.ReadFile(c.Output)
	if readErr != nil {
		t.Fatal(readErr, err)
	}
	return events(t, bytes.NewBuffer(data)), err
}

func workerCalls(t *testing.T, worker string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(filepath.Dir(worker), "calls"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func rowsOf(rows []Event, kind string) []Event {
	var matching []Event
	for _, row := range rows {
		if row["recense.event.type"] == kind {
			matching = append(matching, row)
		}
	}
	return matching
}

func assertFields(t *testing.T, got Event, want Event) {
	t.Helper()
	for key, value := range want {
		if !reflect.DeepEqual(got[key], value) {
			t.Errorf("%s = %#v, want %#v in %#v", key, got[key], value, got)
		}
	}
}

func TestCollectionSchemaSnapshotsAndReplicaCache(t *testing.T) {
	db := fixtureDB()
	worker := fixtureWorker(t, db)
	c := collectionConfig(t, worker)
	c.Runtime, c.Kubernetes = "kubernetes", discoverFixture(t, repository+"@"+requestedDigest, repository+"@"+verifiedDigest)
	c.MaxExtractBytes = 123456
	firstIDs := map[string]any{}
	for cycle := range 3 {
		if cycle == 2 {
			schedule, err := loadSnapshotSchedule(c.StateFile, c.InventoryInterval)
			if err != nil {
				t.Fatal(err)
			}
			for key := range schedule.sent {
				schedule.sent[key] = time.Now().Add(-c.InventoryInterval)
			}
			writeFixture(t, c.StateFile, jsonLine(t, schedule.sent), 0600)
		}
		rows, err := runCollection(t, c)
		if err != nil {
			t.Fatal(err)
		}
		due := cycle != 1
		for _, row := range rows {
			assertFields(t, row, Event{"service.name": "recense", "recense.schema.version": float64(3), "host.id": "machine-123",
				"host.name": "worker-1", "deployment.environment.name": "prod", "service.version": "test", "k8s.cluster.name": "fixture-cluster"})
			if _, err := time.Parse(time.RFC3339Nano, row["timestamp"].(string)); err != nil {
				t.Fatal(err)
			}
		}
		completed := rowsOf(rows, "vulnerability.scan_completed")
		findings := rowsOf(rows, "vulnerability.finding")
		packages := rowsOf(rows, "software.inventory")
		snapshots := rowsOf(rows, "software.inventory_completed")
		containers := rowsOf(rows, "container.inventory")
		discovery := rowsOf(rows, "container.discovery_completed")
		collection := rowsOf(rows, "agent.collection_completed")
		if len(completed) != 3 || len(findings) != 6 || len(containers) != 2 || len(discovery) != 1 || len(collection) != 1 ||
			(due && (len(packages) != 6 || len(snapshots) != 3)) ||
			(!due && (len(packages) != 0 || len(snapshots) != 0)) {
			t.Fatalf("unexpected collection events: %v", rows)
		}
		id := collection[0]["recense.collection.id"]
		assertFields(t, collection[0], Event{"recense.status": "success", "recense.collection.failure_count": float64(0), "recense.collection.missed_count": float64(0)})
		assertFields(t, discovery[0], Event{"recense.status": "success", "recense.discovery.container_count": float64(2),
			"recense.target.container.runtime": "kubernetes", "recense.collection.id": id})
		refs := []string{repository + "@" + requestedDigest, repository + "@" + verifiedDigest}
		scanIDs := map[any]bool{}
		for i, completion := range completed {
			scanID := completion["recense.scan.id"]
			if scanID == nil || scanIDs[scanID] {
				t.Fatalf("missing or duplicate scan ID: %#v", completion)
			}
			scanIDs[scanID] = true
			targetID := completion["recense.target.id"].(string)
			if cycle == 0 {
				firstIDs[targetID] = scanID
			} else if firstIDs[targetID] == scanID {
				t.Fatal("reused a previous scan ID")
			}
			assertFields(t, completion, Event{
				"recense.status": "success", "recense.package.count": float64(2), "recense.vulnerability.count": float64(2),
				"recense.inventory.snapshot_sent": due, "recense.vulnerability.high_count": float64(1),
				"recense.vulnerability.low_count": float64(1), "recense.vulnerability.critical_count": float64(0),
				"recense.vulnerability.medium_count": float64(0), "recense.vulnerability.negligible_count": float64(0),
				"recense.vulnerability.unknown_count": float64(0), "recense.vulnerability.fix_available_count": float64(1),
				"recense.scanner.name": "grype", "recense.scanner.version": protocol.ScannerVersion,
				"recense.vulnerability.db.valid": true, "recense.vulnerability.db.built_at": db.Built,
				"recense.vulnerability.db.schema_version": db.SchemaVersion,
			})
			if _, ok := completion["recense.scan.duration_seconds"].(float64); !ok {
				t.Fatal("duration is not numeric")
			}
			if i == 0 {
				assertFields(t, completion, Event{"recense.target.type": "host", "recense.target.id": "machine-123"})
			} else {
				targetFields := Event{
					"recense.target.container.id": fmt.Sprintf("c%d", i-1), "recense.target.container.name": "app",
					"recense.target.container.runtime": "containerd", "recense.target.k8s.namespace.name": "production",
					"recense.target.k8s.pod.name": fmt.Sprintf("app-%d", i-1), "recense.target.k8s.container.name": "app",
					"recense.target.image.reference": refs[i-1], "recense.target.image.name": repository + ":tag",
					"recense.target.image.id": refs[i-1],
				}
				assertFields(t, completion, targetFields)
				assertFields(t, completion, Event{"recense.target.type": "container", "recense.target.id": targetFields["recense.target.container.id"],
					"recense.target.image.verified_digest": verifiedDigest, "recense.cache.hit": cycle != 0 || i == 2})
				assertFields(t, containers[i-1], targetFields)
				assertFields(t, containers[i-1], Event{"recense.collection.id": id})
			}
			assertFields(t, findings[2*i], Event{"recense.scan.id": scanID, "recense.target.id": targetID, "recense.package.id": "pkg1",
				"recense.package.name": "openssl", "recense.package.version": "1.0", "recense.package.type": "deb",
				"recense.package.purl": "pkg:deb/ubuntu/openssl@1.0", "recense.package.paths": []any{"/var/lib/dpkg/status"},
				"recense.vulnerability.id": "TEST-001", "recense.vulnerability.severity": "High", "recense.vulnerability.namespace": "ubuntu:test",
				"recense.vulnerability.fix.state": "fixed", "recense.vulnerability.fix.versions": []any{"1.1"}, "recense.vulnerability.fix.available": true,
				"recense.scanner.name": "grype"})
			assertFields(t, findings[2*i+1], Event{"recense.scan.id": scanID, "recense.package.paths": []any{},
				"recense.vulnerability.fix.versions": []any{}, "recense.vulnerability.fix.available": false})
			if due {
				assertFields(t, packages[2*i+1], Event{"recense.scan.id": scanID, "recense.package.name": "safe-package", "recense.package.paths": []any{}})
				assertFields(t, snapshots[i], Event{"recense.scan.id": scanID, "recense.status": "success", "recense.package.count": float64(2)})
			}
		}
	}
	calls := workerCalls(t, worker)
	if strings.Count(calls, "scan-image ") != 1 || strings.Count(calls, "scan-dir ") != 3 ||
		strings.Count(calls, "--emit-packages=false") != 1 || strings.Contains(calls, "db-update") {
		t.Fatalf("unexpected worker calls:\n%s", calls)
	}
	for _, arg := range []string{"--root " + c.Root, "--base-path " + c.Root, "--exclude proc", "--exclude var/lib/kubelet",
		"--db-dir " + c.dbDir(), "--max-age " + c.DBMaxAge.String(), "--temp-dir " + filepath.Join(c.TempDir, scanWorkspacePrefix),
		"--timeout " + c.Timeout.String(), "--ref " + requestedRef, "--platform " + c.Platform, "--max-extract-bytes=123456"} {
		if !strings.Contains(calls, arg) {
			t.Errorf("missing worker argument %s in %s", arg, calls)
		}
	}
}

func TestFailedDBRefreshUsesLastValidDB(t *testing.T) {
	db := fixtureDB()
	worker := fixtureWorker(t, db)
	c := collectionConfig(t, worker)
	c.Runtime, c.Kubernetes = "kubernetes", discoverFixture(t, requestedRef)
	if _, err := runCollection(t, c); err != nil {
		t.Fatal(err)
	}
	db.RefreshedAt = time.Now().Add(-2 * c.DBRefreshInterval)
	db.AgeHours = 9999
	dir := filepath.Dir(worker)
	writeFixture(t, filepath.Join(dir, "db"), jsonLine(t, db), 0600)
	writeFixture(t, filepath.Join(dir, "refresh-fails"), "", 0600)
	c.DBListingURL = "https://listing.example/db.json"
	rows, err := runCollection(t, c)
	if err == nil {
		t.Fatal("refresh failure was hidden")
	}
	warnings := rowsOf(rows, "agent.error")
	scans := rowsOf(rows, "vulnerability.scan_completed")
	if len(warnings) != 1 || len(scans) != 2 {
		t.Fatalf("unexpected events: %#v", rows)
	}
	assertFields(t, warnings[0], Event{"recense.stage": "db_refresh", "recense.error": "recense-worker db-update exited with status 7"})
	for _, row := range scans {
		assertFields(t, row, Event{"recense.status": "success", "recense.vulnerability.db.valid": true,
			"recense.vulnerability.db.built_at": db.Built, "recense.vulnerability.db.schema_version": db.SchemaVersion,
			"recense.vulnerability.db.stale": true, "recense.vulnerability.db.refresh_error": warnings[0]["recense.error"]})
		age, ok := row["recense.vulnerability.db.age_hours"].(float64)
		if !ok || age < 1 || age > 1.1 {
			t.Fatalf("incorrect live DB age: %v", age)
		}
	}
	assertFields(t, scans[1], Event{"recense.cache.hit": true, "recense.target.image.verified_digest": verifiedDigest})
	calls := workerCalls(t, worker)
	if !strings.Contains(calls, "--listing-url "+c.DBListingURL+"\ndb-status ") || strings.Contains(fmt.Sprint(rows, err), "registry-token-secret") {
		t.Fatalf("unexpected refresh execution or output: %s", calls)
	}
}

func TestMissingTargetsReportFailedScans(t *testing.T) {
	for _, validDB := range []bool{false, true} {
		t.Run(strconv.FormatBool(validDB), func(t *testing.T) {
			db := fixtureDB()
			db.Valid = validDB
			worker := fixtureWorker(t, db)
			writeFixture(t, filepath.Join(filepath.Dir(worker), "refresh-fails"), "", 0600)
			c := collectionConfig(t, worker)
			c.Runtime, c.Kubernetes = "kubernetes", discoverFixture(t, requestedRef, "")
			rows, err := runCollection(t, c)
			if err == nil {
				t.Fatal("missed scans should fail the collection")
			}
			scans, collection := rowsOf(rows, "vulnerability.scan_completed"), rowsOf(rows, "agent.collection_completed")
			if len(scans) != 3 || len(collection) != 1 {
				t.Fatalf("missing completion: %#v", rows)
			}
			assertFields(t, scans[2], Event{"recense.target.id": "c1", "recense.status": "failed",
				"recense.error": "container has no verified registry image digest"})
			calls := workerCalls(t, worker)
			if validDB {
				assertFields(t, collection[0], Event{"recense.status": "failed", "recense.collection.missed_count": float64(1), "recense.collection.failure_count": float64(1)})
				if strings.Count(calls, "scan-image ") != 1 {
					t.Fatalf("unexpected worker calls: %s", calls)
				}
			} else {
				for _, row := range scans[:2] {
					assertFields(t, row, Event{"recense.status": "failed", "recense.error": errNoDB.Error(), "recense.vulnerability.db.valid": false})
					if _, ok := row["recense.vulnerability.count"]; ok {
						t.Fatalf("failed scan reported finding counts: %#v", row)
					}
				}
				assertFields(t, collection[0], Event{"recense.status": "failed", "recense.collection.missed_count": float64(3), "recense.collection.failure_count": float64(4)})
				inventories := rowsOf(rows, "software.inventory_completed")
				if len(inventories) != 2 || len(rowsOf(rows, "software.inventory")) != 4 {
					t.Fatalf("expected host and image inventories without a DB: %#v", rows)
				}
				for i, inventory := range inventories {
					assertFields(t, inventory, Event{"recense.status": "success", "recense.package.count": float64(2),
						"recense.scan.id": scans[i]["recense.scan.id"]})
				}
				for _, op := range []string{"scan-dir ", "scan-image "} {
					_, invocation, found := strings.Cut(calls, op)
					line, _, _ := strings.Cut(invocation, "\n")
					if !found || !strings.Contains(line, "--catalog-only=true --emit-packages=true") || strings.Contains(line, "--db-dir") {
						t.Fatalf("unexpected catalog-only invocation: %s", calls)
					}
				}
				rows, err = runCollection(t, c)
				if err == nil || len(rowsOf(rows, "software.inventory_completed")) != 0 ||
					strings.Count(workerCalls(t, worker), "--catalog-only=true") != 2 {
					t.Fatalf("repeated a completed inventory snapshot: %#v, %v", rows, err)
				}
			}
		})
	}
}

func TestMissingDBIsInstalledBeforeScanning(t *testing.T) {
	db := fixtureDB()
	worker := fixtureWorker(t, db)
	dir := filepath.Dir(worker)
	writeFixture(t, filepath.Join(dir, "next-db"), jsonLine(t, db), 0600)
	writeFixture(t, filepath.Join(dir, "db"), jsonLine(t, protocol.DBStatus{}), 0600)
	c := collectionConfig(t, worker)
	rows, err := runCollection(t, c)
	if err != nil {
		t.Fatal(err)
	}
	completed := rowsOf(rows, "vulnerability.scan_completed")
	if len(completed) != 1 {
		t.Fatalf("generated %d scan completions", len(completed))
	}
	assertFields(t, completed[0], Event{"recense.status": "success", "recense.vulnerability.db.valid": true,
		"recense.vulnerability.db.schema_version": db.SchemaVersion})
	var commands []string
	for line := range strings.SplitSeq(strings.TrimSpace(workerCalls(t, worker)), "\n") {
		command, _, _ := strings.Cut(line, " ")
		commands = append(commands, command)
	}
	if want := []string{"db-status", "db-update", "db-status", "scan-dir"}; !reflect.DeepEqual(commands, want) {
		t.Fatalf("worker commands = %v, want %v", commands, want)
	}
}

func TestDBRefreshRunsEveryDailyCycle(t *testing.T) {
	now := time.Now().UTC()
	old := fixtureDB()
	old.RefreshedAt = now.Add(-48 * time.Hour)
	worker := fixtureWorker(t, old)
	c := collectionConfig(t, worker)
	c.Once, c.Jitter, c.DBJitter = false, 3*time.Minute, 10*time.Minute
	waits := 0
	r := &dbRefresh{
		now: func() time.Time { return now },
		waitJitter: func(_ context.Context, max time.Duration) error {
			if max != c.DBJitter {
				t.Fatalf("DB jitter bound = %v, want %v", max, c.DBJitter)
			}
			now = now.Add(max)
			waits++
			return nil
		},
	}
	cycleStart := now
	for day := range 4 {
		now = cycleStart
		if _, err := r.check(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		if updates := strings.Count(workerCalls(t, worker), "db-update "); updates != day+1 || waits != day {
			t.Fatalf("day %d: %d DB updates and %d jitter waits", day, updates, waits)
		}
		if want := cycleStart.Add(c.DBRefreshInterval); !r.next.Equal(want) {
			t.Fatalf("day %d: next refresh = %v, want %v", day, r.next, want)
		}
		if _, err := r.check(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		if updates := strings.Count(workerCalls(t, worker), "db-update "); updates != day+1 || waits != day {
			t.Fatalf("day %d: refreshed again before the interval elapsed", day)
		}
		cycleStart = cycleStart.Add(c.Interval + c.Jitter)
	}
}

func TestHostOnlyReportsEmptyDiscoveryAfterKubernetes(t *testing.T) {
	c := collectionConfig(t, fixtureWorker(t, fixtureDB()))
	c.Runtime, c.Kubernetes = "kubernetes", discoverFixture(t, requestedRef)
	var previousID any
	for _, runtime := range []string{"kubernetes", "none"} {
		c.Runtime = runtime
		rows, err := runCollection(t, c)
		if err != nil {
			t.Fatal(err)
		}
		discovery := rowsOf(rows, "container.discovery_completed")
		collection := rowsOf(rows, "agent.collection_completed")
		wantCount := 1
		if runtime == "none" {
			wantCount = 0
		}
		if len(discovery) != 1 || len(collection) != 1 || len(rowsOf(rows, "container.inventory")) != wantCount {
			t.Fatalf("unexpected %s discovery events: %#v", runtime, rows)
		}
		id := collection[0]["recense.collection.id"]
		if id == nil || id == previousID {
			t.Fatalf("invalid collection ID %v", id)
		}
		previousID = id
		assertFields(t, discovery[0], Event{"recense.status": "success", "recense.discovery.container_count": float64(wantCount),
			"recense.target.container.runtime": runtime, "recense.collection.id": id})
	}
}

func TestInventorySurvivesMatcherFailure(t *testing.T) {
	db := fixtureDB()
	dir := t.TempDir()
	report := withInventoryCompletion(t, fixtureScan(t, false, db))
	inventory, _, _ := strings.Cut(report, `{"type":"finding"`)
	writeFixture(t, filepath.Join(dir, "inventory"), inventory, 0600)
	c := collectionConfig(t, filepath.Join(dir, "worker"))
	c.StateFile = filepath.Join(dir, "state")
	scriptWorker(t, c.Worker, `
cd "${0%/*}"
cat inventory
while [ ! -f state ]; do sleep 0.02; done
exit 9
`)
	schedule, err := loadSnapshotSchedule(c.StateFile, c.InventoryInterval)
	if err != nil {
		t.Fatal(err)
	}
	c.snapshots = schedule
	host := target{Kind: "host", ID: "machine-123"}
	var output bytes.Buffer
	if err := scan(t.Context(), c, &emitter{writer: &output}, host, db, nil); err == nil {
		t.Fatal("matcher failure was hidden")
	}
	rows := events(t, &output)
	inventories := rowsOf(rows, "software.inventory_completed")
	scans := rowsOf(rows, "vulnerability.scan_completed")
	if len(inventories) != 1 || len(scans) != 1 || len(rowsOf(rows, "software.inventory")) != 2 {
		t.Fatalf("unexpected scan events: %#v", rows)
	}
	assertFields(t, inventories[0], Event{"recense.status": "success", "recense.package.count": float64(2)})
	assertFields(t, scans[0], Event{"recense.status": "failed", "recense.error": "recense-worker scan-dir exited with status 9",
		"recense.scan.id": inventories[0]["recense.scan.id"], "recense.inventory.snapshot_sent": true})
	saved, err := loadSnapshotSchedule(c.StateFile, c.InventoryInterval)
	if err != nil || saved.due(snapshotKey(c.HostID, host), time.Now()) {
		t.Fatalf("completed inventory was not saved: %v", err)
	}
}

func TestWorkerErrorEventPreservedOnFailure(t *testing.T) {
	dir := t.TempDir()
	c := collectionConfig(t, filepath.Join(dir, "worker"))
	scriptWorker(t, c.Worker, `
printf '%s\n' '{"type":"error","error":"extract image: image exceeds maximum extracted bytes"}'
exit 1
`)
	img := target{Kind: "container", ID: "c-1", ImageReference: "example.com/repo@sha256:" + strings.Repeat("a", 64)}
	var output bytes.Buffer
	err := scan(t.Context(), c, &emitter{writer: &output}, img, fixtureDB(), nil)
	if err == nil || err.Error() != "extract image: image exceeds maximum extracted bytes" {
		t.Fatalf("scan error = %v", err)
	}
	scans := rowsOf(events(t, &output), "vulnerability.scan_completed")
	if len(scans) != 1 {
		t.Fatalf("expected 1 scan completion event, got %#v", scans)
	}
	assertFields(t, scans[0], Event{
		"recense.status": "failed",
		"recense.error":  "extract image: image exceeds maximum extracted bytes",
	})
}

func TestWorkerErrorEventValidation(t *testing.T) {
	emit := func(string, Event) error { return nil }
	for _, tc := range []struct {
		name, expected, line string
	}{
		{"empty", "", `{"type":"error","error":""}`},
		{"newline", "", `{"type":"error","error":"bad\nline"}`},
		{"too long", "", fmt.Sprintf(`{"type":"error","error":%q}`, strings.Repeat("x", 201))},
		{"during cache replay", "finding", `{"type":"error","error":"extract image failed"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s scanStream
			if _, err := s.consume([]byte(tc.line), tc.expected, false, emit); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
	var s scanStream
	if kind, err := s.consume([]byte(`{"type":"error","error":"extract image failed"}`), "", false, emit); err != nil || kind != "error" {
		t.Fatalf("valid error event failed: kind=%q err=%v", kind, err)
	}
	if _, err := s.consume([]byte(`{"type":"inventory_completed","inventory":{"package_count":0}}`), "", false, emit); err == nil {
		t.Fatal("accepted record after error event")
	}
}

func TestScanFailuresNeverReportClean(t *testing.T) {
	db := fixtureDB()
	for _, tc := range []struct {
		name, report string
		exit         int
	}{
		{"command failure", fixtureScan(t, false, db), 1},
		{"invalid JSON", "sensitive-parser-input", 0},
		{"missing summary", "", 0},
		{"incomplete inventory", strings.Replace(fixtureScan(t, false, db), `"package_count":2`, `"package_count":3`, 1), 0},
		{"record after summary", fixtureScan(t, false, db) + fixtureScan(t, false, db), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultConfig()
			c.Worker = scriptWorker(t, filepath.Join(t.TempDir(), "worker"), fmt.Sprintf(
				"cat <<'REPORT'\n%s\nREPORT\necho 'secret-stderr' >&2\nexit %d\n", strings.TrimSuffix(tc.report, "\n"), tc.exit))
			if tc.report == "" {
				c.Worker = scriptWorker(t, c.Worker, "exit 0\n")
			}
			var b bytes.Buffer
			err := scan(t.Context(), c, &emitter{writer: &b}, target{Kind: "host", ID: "h"}, db, nil)
			if err == nil {
				t.Fatal("expected failure")
			}
			rows := events(t, &b)
			finals := rowsOf(rows, "vulnerability.scan_completed")
			if len(finals) != 1 || finals[0]["recense.status"] != "failed" || len(rowsOf(rows, "software.inventory_completed")) != 0 {
				t.Fatalf("invalid successful completion: %#v", rows)
			}
			if _, ok := finals[0]["recense.vulnerability.count"]; ok {
				t.Fatal("failure reported a finding count")
			}
			for _, secret := range []string{"sensitive-parser-input", "secret-stderr"} {
				if strings.Contains(b.String(), secret) || strings.Contains(err.Error(), secret) {
					t.Fatal("worker diagnostics leaked")
				}
			}
		})
	}
}

type streamingOutput struct {
	ready    string
	findings int
	final    Event
}

func (w *streamingOutput) Write(p []byte) (int, error) {
	var event Event
	if err := json.Unmarshal(p, &event); err != nil {
		return 0, err
	}
	switch event["recense.event.type"] {
	case "vulnerability.finding":
		w.findings++
		if w.findings == 1 {
			if err := os.WriteFile(w.ready, nil, 0600); err != nil {
				return 0, err
			}
		}
	case "vulnerability.scan_completed":
		w.final = event
	}
	return len(p), nil
}

func TestWorkerOutputStreamsBeforeExit(t *testing.T) {
	c := DefaultConfig()
	c.Timeout = 10 * time.Second
	dir := t.TempDir()
	const findings = 12000
	db := fixtureDB()
	writeFixture(t, filepath.Join(dir, "finding"), jsonLine(t, protocol.WorkerEvent{
		Type: "finding", Finding: &protocol.FindingRecord{VulnerabilityID: "CVE-fixture", VulnerabilitySeverity: "High"},
	}), 0600)
	writeFixture(t, filepath.Join(dir, "summary"), jsonLine(t, protocol.WorkerEvent{
		Type: "summary", Summary: &protocol.ScanSummary{FindingCount: findings, SeverityCounts: map[string]int{"high": findings}},
	}), 0600)
	c.Worker = scriptWorker(t, filepath.Join(dir, "worker"), fmt.Sprintf(`
cd "${0%%/*}"
cat finding
while [ ! -f ready ]; do sleep 0.02; done
awk '{for (i=1; i<%d; i++) print $0}' finding
cat summary
`, findings))
	// The worker will wait for the emitter to see the first record before it writes the rest.
	out := &streamingOutput{ready: filepath.Join(dir, "ready")}
	if err := scan(t.Context(), c, &emitter{writer: out}, target{Kind: "host", ID: "h"}, db, nil); err != nil {
		t.Fatal(err)
	}
	if out.findings != findings {
		t.Fatalf("emitted %d findings, want %d", out.findings, findings)
	}
	assertFields(t, out.final, Event{"recense.status": "success", "recense.vulnerability.count": float64(findings)})
}

func TestWorkerEnvironmentAndLineLimit(t *testing.T) {
	t.Setenv("UNRELATED_SECRET", "must-not-inherit")
	t.Setenv("AWS_REGION", "fixture")
	t.Setenv("KUBERNETES_SERVICE_HOST", "cluster")
	t.Setenv("DOCKER_CONFIG", "ambient-config")
	t.Setenv("TMPDIR", "/ambient/tmp")
	t.Setenv("GOGC", "off")
	c := DefaultConfig()
	c.WorkerMemLimit, c.WorkerGOGC, c.DockerConfig = "48MiB", 15, "explicit-config"
	var got = map[string]string{}
	for _, entry := range workerEnv(c, "scan-dir", "/scoped/workspace") {
		key, value, _ := strings.Cut(entry, "=")
		got[key] = value
	}
	want := map[string]string{"AWS_REGION": "fixture", "KUBERNETES_SERVICE_HOST": "cluster", "DOCKER_CONFIG": "explicit-config",
		"TMPDIR": "/scoped/workspace", "GOMEMLIMIT": "48MiB", "GOGC": "15", "GOMAXPROCS": "1", "LC_ALL": "C", "LANG": "C"}
	for key, value := range want {
		if got[key] != value {
			t.Errorf("%s = %q, want %q", key, got[key], value)
		}
	}
	if _, ok := got["UNRELATED_SECRET"]; ok {
		t.Fatal("worker inherited unrelated environment secret")
	}
	err := readLines(t.Context(), strings.NewReader(strings.Repeat("x", maxWorkerLine+1)), func([]byte) error {
		t.Fatal("read an oversized line")
		return nil
	})
	if err == nil {
		t.Fatal("worker line limit ignored")
	}
}

func TestWorkerTimeoutWithInheritedStdout(t *testing.T) {
	c := DefaultConfig()
	c.Timeout = 100 * time.Millisecond
	c.Worker = scriptWorker(t, filepath.Join(t.TempDir(), "worker"), "sleep 2 &\nwait\n")
	err := runWorker(t.Context(), c, []string{"scan-dir"}, func([]byte) error { return nil })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline, got %v", err)
	}
}

func TestRunReapsAbandonedScanWorkspaces(t *testing.T) {
	c := collectionConfig(t, fixtureWorker(t, fixtureDB()))
	c.TempDir = filepath.Join(c.TempDir, "scratch")
	for _, name := range []string{"recense-scan-abandoned", "recense-worker-abandoned", "recense-scan-active", "unrelated"} {
		writeFixture(t, filepath.Join(c.TempDir, name, "partial", "sbom.json"), "scratch", 0600)
	}
	activeLock, err := lockWorkspace(filepath.Join(c.TempDir, "recense-scan-active"))
	if err != nil {
		t.Fatal(err)
	}
	defer activeLock.Close()

	if _, err := runCollection(t, c); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(c.TempDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if entry.Name() == tempDirLockName {
			continue
		}
		names = append(names, entry.Name())
	}
	want := []string{"recense-scan-active", "unrelated"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("unexpected scratch entries: got %v, want %v", names, want)
	}
	if _, err := os.Stat(filepath.Join(c.TempDir, "recense-scan-active", "partial", "sbom.json")); err != nil {
		t.Fatalf("concurrent startup removed active workspace contents: %v", err)
	}
}

func TestConcurrentWorkspaceCreationAndReap(t *testing.T) {
	tempDir := t.TempDir()
	done := make(chan struct{})
	reaperDone := make(chan struct{})
	go func() {
		defer close(reaperDone)
		for {
			select {
			case <-done:
				return
			default:
				reapAbandonedWorkspaces(tempDir)
			}
		}
	}()
	for range 50 {
		workspace, lockFile, err := createScanWorkspace(tempDir)
		if err != nil {
			close(done)
			<-reaperDone
			t.Fatalf("createScanWorkspace raced with reaper: %v", err)
		}
		if _, err := os.Stat(workspace); err != nil {
			_ = lockFile.Close()
			close(done)
			<-reaperDone
			t.Fatalf("reaper removed active locked workspace: %v", err)
		}
		_ = os.RemoveAll(workspace)
		_ = lockFile.Close()
	}
	close(done)
	<-reaperDone
}

func TestWorkerFailureRemovesScanWorkspace(t *testing.T) {
	for _, tc := range []struct{ operation, terminate, wantError string }{
		{"scan-dir", "exit 7", "exited with status 7"},
		{"scan-image", "kill -KILL $$", "failed"},
	} {
		t.Run(tc.operation, func(t *testing.T) {
			c := DefaultConfig()
			c.TempDir = t.TempDir()
			c.Worker = scriptWorker(t, filepath.Join(t.TempDir(), "worker"), `
test "$2" = --temp-dir
test "$TMPDIR" = "$3"
mkdir "$3/recense-worker-partial" "$TMPDIR/syft-cataloger-tmp"
touch "$3/recense-worker-partial/sbom.json" "$TMPDIR/syft-cataloger-tmp/module.ko"
printf '%s\n' "$3"
`+tc.terminate+"\n")
			var workspace string
			err := runWorker(t.Context(), c, []string{tc.operation}, func(line []byte) error {
				workspace = string(line)
				if _, err := os.Stat(filepath.Join(workspace, "recense-worker-partial", "sbom.json")); err != nil {
					return err
				}
				_, err := os.Stat(filepath.Join(workspace, "syft-cataloger-tmp", "module.ko"))
				return err
			})
			if err == nil || !strings.HasSuffix(err.Error(), tc.wantError) {
				t.Fatalf("unexpected worker result: %v", err)
			}
			if filepath.Dir(workspace) != c.TempDir || !strings.HasPrefix(filepath.Base(workspace), scanWorkspacePrefix) {
				t.Fatalf("unexpected scan workspace %q", workspace)
			}
			if _, err := os.Stat(workspace); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("worker left its scan workspace behind: %v", err)
			}
		})
	}
}

func TestEmitterReopensRotatedLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	e := &emitter{output: path}
	if err := e.emit("first", nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := e.emit("second", nil); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "second") || strings.Contains(string(b), "first") {
		t.Fatalf("wrong log: %s", b)
	}
}
