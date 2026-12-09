package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSnapshotScheduleRecoveryAndTargetIsolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(path, []byte(`{"broken":`), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := loadSnapshotSchedule(path, 7*24*time.Hour)
	if err == nil {
		t.Fatal("accepted corrupt state")
	}
	now := time.Now()
	host := target{Kind: "host", ID: "h"}
	key := snapshotKey("h", host)
	if !s.due(key, now) {
		t.Fatal("corrupt state suppressed snapshot")
	}
	if err := s.record(key, now); err != nil {
		t.Fatal(err)
	}
	if s.due(key, now.Add(24*time.Hour)) || !s.due(key, now.Add(7*24*time.Hour)) {
		t.Fatal("wrong schedule")
	}
	if !s.due(key, now.Add(-time.Hour)) {
		t.Fatal("clock rollback suppressed snapshot")
	}
	if !s.due(snapshotKey("other-host", host), now) || !s.due(snapshotKey("h", target{Kind: "container", ID: "h"}), now) {
		t.Fatal("targets share schedule")
	}
	s.sent["expired"] = now.Add(-8 * 24 * time.Hour)
	if err := s.record(key, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.sent["expired"]; ok {
		t.Fatal("expired container state retained")
	}
}

func TestFailedInventoryDoesNotAdvanceSnapshotSchedule(t *testing.T) {
	s, err := loadSnapshotSchedule(filepath.Join(t.TempDir(), "state"), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	db := fixtureDB()
	c := DefaultConfig()
	c.HostID, c.snapshots = "h", s
	c.Worker = scriptWorker(t, filepath.Join(t.TempDir(), "worker"), "echo oops\n")
	target := target{Kind: "host", ID: "h"}
	var b bytes.Buffer
	if scan(t.Context(), c, &emitter{writer: &b}, target, db, nil) == nil {
		t.Fatal("accepted invalid inventory")
	}
	if !s.due(snapshotKey("h", target), time.Now()) {
		t.Fatal("failed inventory advanced schedule")
	}
}

func TestScheduleWriteFailureDoesNotSkipCVECheck(t *testing.T) {
	dir := t.TempDir()
	s, err := loadSnapshotSchedule(filepath.Join(dir, "state"), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// An existing directory cannot be replaced with the state file.
	if err := os.Mkdir(s.path, 0700); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	db := fixtureDB()
	c := DefaultConfig()
	c.Worker, c.snapshots = fixtureWorker(t, db), s
	if err := scan(t.Context(), c, &emitter{writer: &b}, target{Kind: "host", ID: "h"}, db, nil); err != nil {
		t.Fatal(err)
	}
	rows := events(t, &b)
	warnings := 0
	for _, r := range rows {
		if r["recense.event.type"] == "agent.error" {
			warnings++
		}
	}
	if warnings != 1 || rows[len(rows)-1]["recense.status"] != "success" {
		t.Fatal("state error hid CVE results")
	}
}
