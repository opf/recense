package matcher

import (
	"strings"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/syft/syft/artifact"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// The CLI installs these rules by default. They run after matcher
// suppressions and deduplication.
var kernelHeaderRules = []match.IgnoreRule{
	{Package: match.IgnoreRulePackage{Name: "kernel-headers", UpstreamName: "kernel", Type: string(syftPkg.RpmPkg)}, MatchType: match.ExactIndirectMatch},
	{Package: match.IgnoreRulePackage{Name: "linux(-.*)?-headers-.*", UpstreamName: "linux.*", Type: string(syftPkg.DebPkg)}, MatchType: match.ExactIndirectMatch},
	{Package: match.IgnoreRulePackage{Name: "linux-libc-dev", UpstreamName: "linux", Type: string(syftPkg.DebPkg)}, MatchType: match.ExactIndirectMatch},
	{Package: match.IgnoreRulePackage{Name: "linux-kbuild-.*", UpstreamName: "linux.*", Type: string(syftPkg.DebPkg)}, MatchType: match.ExactIndirectMatch},
}

// Mirrors Grype's ignoredMatchFilter. Ownership rules are stored by owner ID
// so repeated rules for the same advisory and owner share a single entry.
type ignoreIndex struct {
	locations map[string][]match.IgnoreFilter
	names     map[string][]match.IgnoreFilter
	vulns     map[string][]match.IgnoreFilter
	ownership map[relatedOwner]map[string]struct{}
	other     []match.IgnoreFilter
}

type relatedOwner struct {
	kind artifact.RelationshipType
	id   pkg.ID
}

func newIgnoreIndex() ignoreIndex {
	return ignoreIndex{
		locations: make(map[string][]match.IgnoreFilter),
		names:     make(map[string][]match.IgnoreFilter),
		vulns:     make(map[string][]match.IgnoreFilter),
		ownership: make(map[relatedOwner]map[string]struct{}),
	}
}

func (i *ignoreIndex) add(filter match.IgnoreFilter) {
	switch rule := filter.(type) {
	case match.IgnoreRule:
		switch {
		case rule.Package.Location != "" && !strings.ContainsRune(rule.Package.Location, '*'):
			i.locations[rule.Package.Location] = append(i.locations[rule.Package.Location], rule)
			return
		case rule.Package.Name != "":
			i.names[rule.Package.Name] = append(i.names[rule.Package.Name], rule)
			return
		case rule.Vulnerability != "" && rule.IncludeAliases:
			i.vulns[rule.Vulnerability] = append(i.vulns[rule.Vulnerability], rule)
			return
		}
	case match.IgnoreRelatedPackage:
		if rule.VulnerabilityID != "" {
			owner := relatedOwner{kind: rule.RelationshipType, id: rule.RelatedPackageID}
			if i.ownership[owner] == nil {
				i.ownership[owner] = make(map[string]struct{})
			}
			i.ownership[owner][rule.VulnerabilityID] = struct{}{}
			return
		}
	}
	i.other = append(i.other, filter)
}

func (i ignoreIndex) drops(m match.Match) bool {
	if dropsMatch(m, i.vulns[m.Vulnerability.ID]) {
		return true
	}
	for _, alias := range m.Vulnerability.RelatedVulnerabilities {
		if dropsMatch(m, i.vulns[alias.ID]) {
			return true
		}
	}
	if len(i.ownership) > 0 && i.dropsOwned(m) {
		return true
	}
	if dropsMatch(m, i.names[m.Package.Name]) {
		return true
	}
	if len(i.locations) > 0 {
		for _, loc := range m.Package.Locations.ToSlice() {
			if dropsMatch(m, i.locations[loc.RealPath]) {
				return true
			}
		}
	}
	return dropsMatch(m, i.other)
}

func (i ignoreIndex) dropsOwned(m match.Match) bool {
	for kind, related := range m.Package.RelatedPackages {
		for _, p := range related {
			rules := i.ownership[relatedOwner{kind: kind, id: p.ID}]
			if _, found := rules[m.Vulnerability.ID]; found {
				return true
			}
			for _, alias := range m.Vulnerability.RelatedVulnerabilities {
				if _, found := rules[alias.ID]; found {
					return true
				}
			}
		}
	}
	return false
}

func dropsMatch[T match.IgnoreFilter](m match.Match, filters []T) bool {
	for _, filter := range filters {
		if filter.IgnoreMatch(m) != nil {
			return true
		}
	}
	return false
}
