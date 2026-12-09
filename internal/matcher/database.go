package matcher

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/opf/recense/internal/protocol"
	"gorm.io/gorm"
)

func findDBDir(path string) (string, error) {
	if path == "" {
		return "", errors.New("DB directory is required")
	}
	for _, dir := range []string{path, filepath.Join(path, "6")} {
		info, err := os.Stat(filepath.Join(dir, v6.VulnerabilityDBFileName))
		if err == nil && info.Mode().IsRegular() {
			return dir, nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	return "", fmt.Errorf("no %s in %q or its 6 subdirectory: %w", v6.VulnerabilityDBFileName, path, os.ErrNotExist)
}

func readDBStatus(reader v6.DBMetadataStoreReader, dir string) (protocol.DBStatus, error) {
	metadata, err := reader.GetDBMetadata()
	if err != nil {
		return protocol.DBStatus{}, fmt.Errorf("read DB metadata: %w", err)
	}
	if metadata == nil || metadata.BuildTimestamp == nil || metadata.BuildTimestamp.IsZero() {
		return protocol.DBStatus{}, errors.New("DB metadata is missing the build timestamp")
	}
	description := v6.DescriptionFromMetadata(metadata)
	status := protocol.DBStatus{
		SchemaVersion: description.SchemaVersion.String(),
		Built:         description.Built.String(),
		Valid:         true,
	}
	raw, err := os.ReadFile(filepath.Join(dir, v6.ImportMetadataFileName))
	if errors.Is(err, os.ErrNotExist) {
		return status, nil
	}
	if err != nil {
		return protocol.DBStatus{}, fmt.Errorf("read DB import metadata: %w", err)
	}
	var imported v6.ImportMetadata
	if err := json.Unmarshal(raw, &imported); err != nil {
		return protocol.DBStatus{}, fmt.Errorf("decode DB import metadata: %w", err)
	}
	status.Digest = imported.Digest
	status.From = imported.Source
	return status, nil
}

type slimReader struct {
	v6.Reader
	db *gorm.DB
}

// Grype's v6 fillRefs also asserts this method on its reader.
func (r slimReader) GetDB() *gorm.DB { return r.db }

// These fields are unused by matching and the finding protocol.
func (slimReader) GetKnownExploitedVulnerabilities(string) ([]v6.KnownExploitedVulnerabilityHandle, error) {
	return nil, nil
}

func (slimReader) GetEpss(string) ([]v6.EpssHandle, error) { return nil, nil }
func (slimReader) GetCWEs(string) ([]v6.CWEHandle, error)  { return nil, nil }

func (r slimReader) GetVulnerabilities(spec *v6.VulnerabilitySpecifier, opts *v6.GetVulnerabilityOptions) ([]v6.VulnerabilityHandle, error) {
	handles, err := r.Reader.GetVulnerabilities(spec, opts)
	for _, h := range handles {
		if h.BlobValue != nil {
			h.BlobValue.Description = ""
			h.BlobValue.References = nil
		}
	}
	return handles, err
}
