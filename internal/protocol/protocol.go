package protocol

import "time"

// ScannerName and ScannerVersion identify the embedded matching engine.
const (
	ScannerName    = "grype"
	ScannerVersion = "0.121.0"
	SyftVersion    = "1.56.0"
	DBSchemaModel  = 6
)

// PackageRecord is the minimal normalized package record emitted to software.inventory
// and attached to vulnerability.finding events.
type PackageRecord struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Type    string   `json:"type"`
	PURL    string   `json:"purl"`
	Paths   []string `json:"paths"`
}

// FindingRecord is the normalized vulnerability finding emitted to vulnerability.finding.
type FindingRecord struct {
	Package                PackageRecord `json:"package"`
	VulnerabilityID        string        `json:"vulnerability_id"`
	VulnerabilityNamespace string        `json:"vulnerability_namespace"`
	VulnerabilitySeverity  string        `json:"vulnerability_severity"`
	FixState               string        `json:"fix_state"`
	FixVersions            []string      `json:"fix_versions"`
}

// DBStatus describes the on-disk Grype v6 advisory database provenance and freshness.
type DBStatus struct {
	SchemaVersion string    `json:"schema_version"`
	Built         string    `json:"built"`
	From          string    `json:"from,omitempty"`
	Checksum      string    `json:"checksum,omitempty"`
	Digest        string    `json:"digest,omitempty"`
	Valid         bool      `json:"valid"`
	RefreshedAt   time.Time `json:"refreshed_at,omitempty"`
	Stale         bool      `json:"stale,omitempty"`
	AgeHours      float64   `json:"age_hours,omitempty"`
	RefreshError  string    `json:"refresh_error,omitempty"`
}

// ImageIdentity captures verified registry/platform provenance for an image scan.
type ImageIdentity struct {
	RequestedReference string `json:"requested_reference,omitempty"`
	VerifiedDigest     string `json:"verified_digest,omitempty"`
	ConfigDigest       string `json:"config_digest,omitempty"`
	Platform           string `json:"platform,omitempty"`
}

// ScanSummary is written at the end of a worker scan run.
type ScanSummary struct {
	PackageCount      int            `json:"package_count"`
	FindingCount      int            `json:"finding_count"`
	FixAvailableCount int            `json:"fix_available_count"`
	SeverityCounts    map[string]int `json:"severity_counts"`
	ScannerName       string         `json:"scanner_name"`
	ScannerVersion    string         `json:"scanner_version"`
	DB                DBStatus       `json:"db"`
	Image             *ImageIdentity `json:"image,omitempty"`
	DurationSeconds   float64        `json:"duration_seconds"`
}

// InventorySummary reports the number of packages cataloged by the worker.
type InventorySummary struct {
	PackageCount int `json:"package_count"`
}

// WorkerEvent is a single NDJSON line written by recense-worker to stdout.
// Type is one of "package", "inventory_completed", "finding", "summary", "error".
type WorkerEvent struct {
	Type      string            `json:"type"`
	Package   *PackageRecord    `json:"package,omitempty"`
	Inventory *InventorySummary `json:"inventory,omitempty"`
	Finding   *FindingRecord    `json:"finding,omitempty"`
	Summary   *ScanSummary      `json:"summary,omitempty"`
	Error     string            `json:"error,omitempty"`
}
