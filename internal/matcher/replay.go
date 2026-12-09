package matcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/opf/recense/internal/protocol"
)

func replayCandidates(ctx context.Context, input io.Reader, packages []pkg.Package, payloads *packageStore, filter ignoreIndex, emit func(protocol.FindingRecord) error) error {
	decoder := json.NewDecoder(input)

	// A Syft collection has unique package IDs. For a single matcher, a wide
	// package's batches are also disjoint by advisory ID. Across matchers a
	// package stays in one group until Grype has merged all duplicates.
	groupIndex, groupBatch := -1, 0
	var current pkg.Package
	var paths []string
	group := match.NewMatches()
	flush := func() error {
		if groupIndex == -1 {
			return nil
		}
		// Exhaust Enumerate even on an output error so its producer can exit.
		var err error
		for m := range group.Enumerate() {
			if err != nil {
				continue
			}
			err = ctx.Err()
			if err == nil && !dropsMatch(m, kernelHeaderRules) {
				err = emit(normalizedFinding(m, paths))
			}
		}
		return err
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var c candidate
		err := decoder.Decode(&c)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if c.PackageIndex != groupIndex || c.Batch != groupBatch {
			if c.PackageIndex < groupIndex || c.PackageIndex < 0 || c.PackageIndex >= len(packages) || c.Batch < 0 ||
				(c.PackageIndex == groupIndex && c.Batch <= groupBatch) {
				return fmt.Errorf("invalid candidate package or batch index %d/%d", c.PackageIndex, c.Batch)
			}
			if err := flush(); err != nil {
				return err
			}
			group = match.NewMatches()
			groupBatch = c.Batch
			if groupIndex != c.PackageIndex {
				groupIndex = c.PackageIndex
				current = packages[groupIndex]
				payload, err := payloads.get(artifact.ID(current.ID))
				if err != nil {
					return err
				}
				if payload.Locations != nil {
					current.Locations = file.NewLocationSet(payload.Locations...)
				}
				paths = packagePaths(current)
			}
		}
		m := c.toMatch(current)
		if !filter.drops(m) {
			group.Add(m)
		}
	}
	if err := flush(); err != nil {
		return err
	}
	return ctx.Err()
}

func packagePaths(p pkg.Package) []string {
	locations := p.Locations.ToSlice()
	paths := make([]string, 0, len(locations))
	for _, loc := range locations {
		paths = append(paths, loc.RealPath)
	}
	slices.Sort(paths)
	return paths
}

func normalizedFinding(m match.Match, paths []string) protocol.FindingRecord {
	v, p := m.Vulnerability, m.Package
	finding := protocol.FindingRecord{
		Package: protocol.PackageRecord{
			ID:      string(p.ID),
			Name:    p.Name,
			Version: p.Version,
			Type:    string(p.Type),
			PURL:    p.PURL,
			Paths:   append([]string{}, paths...),
		},
		VulnerabilityID:        v.ID,
		VulnerabilityNamespace: v.Namespace,
		FixVersions:            []string{},
	}
	if v.Metadata != nil {
		finding.FixState = string(v.Fix.State)
		finding.FixVersions = append(finding.FixVersions, v.Fix.Versions...)
		slices.Sort(finding.FixVersions)
		finding.VulnerabilityNamespace = v.Metadata.Namespace
		finding.VulnerabilitySeverity = v.Metadata.Severity
	}
	return finding
}
