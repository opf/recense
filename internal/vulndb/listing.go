package vulndb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/distribution"
)

const (
	DefaultListingURL = "https://grype.anchore.io/databases/v6/listing.json"
	officialLatestURL = "https://grype.anchore.io/databases/v6/latest.json"
	maxListingBytes   = 4 << 20
)

// UpdateConfig controls discovery and freshness reporting. A zero Now uses the current time.
type UpdateConfig struct {
	CacheDir   string
	ListingURL string
	HTTPClient *http.Client
	MaxAge     time.Duration
	Now        time.Time
}

func (cfg UpdateConfig) client() *http.Client {
	if cfg.HTTPClient != nil {
		return cfg.HTTPClient
	}
	return http.DefaultClient
}

func fetchListing(ctx context.Context, cfg UpdateConfig) (distribution.Archive, *url.URL, error) {
	var entry distribution.Archive
	address := cfg.ListingURL
	if address == "" {
		address = DefaultListingURL
	}
	resp, err := request(ctx, cfg.client(), address)
	if err != nil {
		return entry, nil, err
	}
	// Grype's v6 publisher serves latest.json. Honor the requested listing URL first.
	if address == DefaultListingURL && resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		address = officialLatestURL
		resp, err = request(ctx, cfg.client(), address)
		if err != nil {
			return entry, nil, err
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return entry, nil, fmt.Errorf("Grype listing HTTP status %d", resp.StatusCode)
	}
	data, err := readBounded(resp.Body, maxListingBytes)
	if err != nil {
		return entry, nil, fmt.Errorf("read Grype listing: %w", err)
	}
	entry, err = selectArchive(bytes.TrimSpace(data))
	if err != nil {
		return entry, nil, err
	}
	if !strings.HasPrefix(entry.Checksum, "sha256:") || len(entry.Checksum) != len("sha256:")+2*sha256.Size {
		return entry, nil, errors.New("Grype listing requires a SHA-256 archive checksum")
	}
	if _, err := hex.DecodeString(strings.TrimPrefix(entry.Checksum, "sha256:")); err != nil {
		return entry, nil, errors.New("invalid Grype archive checksum")
	}
	entry.Checksum = strings.ToLower(entry.Checksum)
	base, err := url.Parse(address)
	if err != nil {
		return entry, nil, err
	}
	if resp.Request != nil {
		base = resp.Request.URL
	}
	rawPath := entry.Path
	if !strings.HasPrefix(rawPath, "http://") && !strings.HasPrefix(rawPath, "https://") &&
		!strings.HasPrefix(rawPath, "/") && !strings.HasPrefix(rawPath, "./") && !strings.HasPrefix(rawPath, "../") {
		rawPath = "./" + rawPath
	}
	source, err := base.Parse(rawPath)
	if err != nil || (source.Scheme != "https" && source.Scheme != "http") || source.Host == "" || source.User != nil {
		return entry, nil, errors.New("invalid Grype archive URL")
	}
	query := source.Query()
	query.Del("checksum")
	source.RawQuery = query.Encode()
	source.Fragment = ""
	return entry, source, nil
}

func selectArchive(data []byte) (distribution.Archive, error) {
	var entries []distribution.Archive
	if bytes.HasPrefix(data, []byte("[")) {
		if err := json.Unmarshal(data, &entries); err != nil {
			return distribution.Archive{}, fmt.Errorf("parse Grype listing: %w", err)
		}
	} else {
		var document struct {
			distribution.LatestDocument
			Available map[string][]distribution.Archive `json:"available"`
		}
		if err := json.Unmarshal(data, &document); err != nil {
			return distribution.Archive{}, fmt.Errorf("parse Grype listing: %w", err)
		}
		entries = append(document.Available[schemaDir], document.Archive)
	}
	var latest distribution.Archive
	for _, entry := range entries {
		if entry.SchemaVersion.Model != db.ModelVersion || entry.SchemaVersion.Revision > db.Revision ||
			entry.Path == "" || entry.Built.IsZero() {
			continue
		}
		if entry.Built.After(latest.Built.Time) ||
			(entry.Built.Equal(latest.Built.Time) && entry.SchemaVersion.GreaterThan(latest.SchemaVersion)) {
			latest = entry
		}
	}
	if latest.Path == "" {
		return latest, errors.New("Grype listing has no compatible v6 archive")
	}
	return latest, nil
}

func urlChecksum(source string) string {
	parsed, err := url.Parse(source)
	if err != nil {
		return ""
	}
	return parsed.Query().Get("checksum")
}

func request(ctx context.Context, client *http.Client, address string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	return client.Do(req)
}

func readBounded(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("input exceeds %d bytes", limit)
	}
	return data, err
}
