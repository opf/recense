package matcher

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"runtime/debug"
	"slices"
	"time"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/match"
	grypematcher "github.com/anchore/grype/grype/matcher"
	"github.com/anchore/grype/grype/matcher/dpkg"
	"github.com/anchore/grype/grype/matcher/java"
	"github.com/anchore/grype/grype/matcher/rpm"
	"github.com/anchore/grype/grype/matcher/stock"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// These are the nonzero defaults from the v0.121.0 CLI matcher configuration.
func defaultMatchers() (map[syftPkg.Type][]match.Matcher, match.Matcher) {
	config := grypematcher.Config{
		Java: java.MatcherConfig{ExternalSearchConfig: java.ExternalSearchConfig{
			MavenBaseURL:   "https://search.maven.org/solrsearch/select",
			MavenRateLimit: 300 * time.Millisecond,
		}},
		Stock: stock.MatcherConfig{UseCPEs: true},
		Dpkg:  dpkg.MatcherConfig{MissingEpochStrategy: version.MissingEpochStrategyZero},
		Rpm:   rpm.MatcherConfig{MissingEpochStrategy: version.MissingEpochStrategyAuto},
	}
	index := make(map[syftPkg.Type][]match.Matcher)
	var fallback match.Matcher
	for _, m := range grypematcher.NewDefaultMatchers(config) {
		if m.Type() == match.StockMatcher {
			fallback = m
			continue
		}
		for _, kind := range m.PackageTypes() {
			index[kind] = append(index[kind], m)
		}
	}
	return index, fallback
}

// A candidate carries the fields used by ignore filters, Match.Fingerprint,
// Match.Merge's record selection and fix union, and normalized output.
type candidate struct {
	PackageIndex int                    `json:"p"`
	Batch        int                    `json:"b,omitempty"`
	ID           string                 `json:"id"`
	Namespace    string                 `json:"ns"`
	Aliases      []string               `json:"aliases,omitempty"`
	PackageName  string                 `json:"name,omitempty"`
	Status       string                 `json:"status,omitempty"`
	Unaffected   bool                   `json:"unaffected,omitempty"`
	FixState     vulnerability.FixState `json:"state"`
	FixVersions  []string               `json:"versions,omitempty"`
	Types        []match.Type           `json:"types,omitempty"`
	Severity     *string                `json:"severity,omitempty"`
	ReportNS     *string                `json:"report_ns,omitempty"`
}

func newCandidate(index, batch int, m match.Match, metadata *vulnerability.Metadata) candidate {
	v := m.Vulnerability
	c := candidate{
		PackageIndex: index,
		Batch:        batch,
		ID:           v.ID,
		Namespace:    v.Namespace,
		PackageName:  v.PackageName,
		Status:       v.Status,
		Unaffected:   v.Unaffected,
		FixState:     v.Fix.State,
		FixVersions:  v.Fix.Versions,
	}
	for _, alias := range v.RelatedVulnerabilities {
		c.Aliases = append(c.Aliases, alias.ID)
	}
	c.Types = matchTypes(m.Details)
	if metadata != nil {
		c.Severity = &metadata.Severity
		if metadata.Namespace != v.Namespace {
			c.ReportNS = &metadata.Namespace
		}
	}
	return c
}

func matchTypes(details match.Details) []match.Type {
	var types []match.Type
	for _, d := range details {
		if !slices.Contains(types, d.Type) {
			types = append(types, d.Type)
		}
	}
	return types
}

func (c candidate) toMatch(p pkg.Package) match.Match {
	v := vulnerability.Vulnerability{
		Reference:   vulnerability.Reference{ID: c.ID, Namespace: c.Namespace},
		PackageName: c.PackageName,
		Status:      c.Status,
		Unaffected:  c.Unaffected,
		Fix:         vulnerability.Fix{State: c.FixState, Versions: c.FixVersions},
	}
	if c.Severity != nil {
		namespace := c.Namespace
		if c.ReportNS != nil {
			namespace = *c.ReportNS
		}
		v.Metadata = &vulnerability.Metadata{Namespace: namespace, Severity: *c.Severity}
	}
	for _, alias := range c.Aliases {
		v.RelatedVulnerabilities = append(v.RelatedVulnerabilities, vulnerability.Reference{ID: alias})
	}
	details := make(match.Details, 0, len(c.Types))
	for _, kind := range c.Types {
		details = append(details, match.Detail{Type: kind})
	}
	return match.Match{Package: p, Vulnerability: v, Details: details}
}

func writeCandidates(ctx context.Context, out *scanFile, provider *pagedProvider, packages []pkg.Package, payloads *packageStore) (ignoreIndex, error) {
	index, fallback := defaultMatchers()
	writer := bufio.NewWriter(out)
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	// Ownership filters can only apply if a scanned package refers to their owner.
	owners := make(map[artifact.RelationshipType]map[pkg.ID]bool)
	for _, p := range packages {
		for kind, related := range p.RelatedPackages {
			if owners[kind] == nil {
				owners[kind] = make(map[pkg.ID]bool)
			}
			for _, parent := range related {
				owners[kind][parent.ID] = true
			}
		}
	}
	ignorers := newIgnoreIndex()
	for i, p := range packages {
		if err := ctx.Err(); err != nil {
			return ignoreIndex{}, err
		}
		if i > 0 && i%50 == 0 && provider.reader.pagesRead > 0 {
			provider.reader.dropCache()
		}
		payload, err := payloads.get(artifact.ID(p.ID))
		if err != nil {
			return ignoreIndex{}, err
		}
		if payload.CPEs != nil {
			p.CPEs = payload.CPEs
		}
		if payload.Locations != nil {
			p.Locations = file.NewLocationSet(payload.Locations...)
		}
		matchers := index[p.Type]
		if len(matchers) == 0 {
			matchers = []match.Matcher{fallback}
		}
		for _, m := range matchers {
			filters, err := writePackageCandidates(encoder, provider, i, p, m, len(matchers) == 1)
			if err != nil {
				return ignoreIndex{}, err
			}
			for _, filter := range filters {
				if rule, ok := filter.(match.IgnoreRelatedPackage); ok && !owners[rule.RelationshipType][rule.RelatedPackageID] {
					continue
				}
				ignorers.add(filter)
			}
		}
		// Replay needs package identity, paths, upstreams and relationships.
		packages[i].CPEs = nil
		packages[i].Licenses = nil
		packages[i].Metadata = nil
	}
	return ignorers, writer.Flush()
}

func writePackageCandidates(out *json.Encoder, provider *pagedProvider, index int, p pkg.Package, matcher match.Matcher, singleMatcher bool) ([]match.IgnoreFilter, error) {
	reader := provider.reader
	reader.checkSize = canBatchMatcher(matcher, p.Distro)
	matches, ignorers, err := callMatcher(matcher, provider, p)
	reader.checkSize = false
	if ctxErr := reader.ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if !reader.wide {
		return encodePackageMatches(out, provider, index, 0, p, matcher, matches, ignorers, err)
	}

	reader.wide = false
	provider.discovery = &advisoryGroups{names: make(map[string]int), records: make(map[v6.ID]int)}
	provider.discoveryFailed = false
	_, _, err = callMatcher(matcher, provider, p)
	groups := provider.discovery
	provider.discovery = nil
	if ctxErr := reader.ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if match.IsFatalError(err) {
		return nil, err
	}
	if provider.discoveryFailed {
		// A query failure may stop this matcher from issuing later queries.
		// Keep the same error handling as the unpartitioned matcher.
		matches, ignorers, err := callMatcher(matcher, provider, p)
		if ctxErr := reader.ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return encodePackageMatches(out, provider, index, 0, p, matcher, matches, ignorers, err)
	}
	buckets, count := groups.partition()

	reader.buckets = buckets
	defer func() { reader.buckets = nil }()
	var allIgnorers []match.IgnoreFilter
	for reader.part = 0; reader.part < count; reader.part++ {
		matches, ignorers, err := callMatcher(matcher, provider, p)
		if ctxErr := reader.ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		batch := 0
		if singleMatcher {
			batch = reader.part
		}
		filters, err := encodePackageMatches(out, provider, index, batch, p, matcher, matches, ignorers, err)
		if err != nil {
			return nil, err
		}
		allIgnorers = append(allIgnorers, filters...)
	}
	return allIgnorers, nil
}

// A discovery run can enumerate all queries only when they depend on the
// package inputs. AlmaLinux, ESM and EUS issue follow-up queries based on
// earlier results, so those paths use handle paging alone.
func canBatchMatcher(m match.Matcher, d *distro.Distro) bool {
	switch m.Type() {
	case match.StockMatcher:
		return true
	case match.DpkgMatcher, match.RpmMatcher:
		return d != nil && len(d.Channels) == 0 && d.Type != distro.AlmaLinux
	default:
		return false
	}
}

func encodePackageMatches(out *json.Encoder, provider vulnerability.Provider, index, batch int, p pkg.Package, matcher match.Matcher, matches []match.Match, ignorers []match.IgnoreFilter, err error) ([]match.IgnoreFilter, error) {
	if err != nil {
		if match.IsFatalError(err) {
			return nil, err
		}
		slog.Debug("Grype matcher returned a recoverable error", "matcher", matcher.Type(), "package", p.Name, "error", err)
	}

	// v0.121.0's CLI leaves ExclusionProvider nil. The built-in rules still run.
	filtered, _ := match.ApplyExplicitIgnoreRules(nil, match.NewMatches(matches...))
	for _, m := range filtered.Sorted() {
		metadata := m.Vulnerability.Metadata
		if metadata == nil {
			metadata, err = provider.VulnerabilityMetadata(m.Vulnerability.Reference)
			if err != nil {
				return nil, err
			}
		}
		if err := out.Encode(newCandidate(index, batch, m, metadata)); err != nil {
			return nil, err
		}
	}
	return ignorers, nil
}

func callMatcher(m match.Matcher, provider vulnerability.Provider, p pkg.Package) (matches []match.Match, ignorers []match.IgnoreFilter, err error) {
	defer func() {
		if panicValue := recover(); panicValue != nil {
			err = match.NewFatalError(m.Type(), fmt.Errorf("%v at:\n%s", panicValue, debug.Stack()))
		}
	}()
	return m.Match(provider, p)
}
