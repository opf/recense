package matcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/syft/syft/cpe"
	"gorm.io/gorm"
)

// Bound the number of handles the Grype provider hydrates at once. Grype
// still owns query construction, constraints, qualifiers and aliases.
const (
	handlePageSize = 96
	wideQuerySize  = 1600
)

var errWideQuery = errors.New("batch a wide vulnerability query")

type pagedProvider struct {
	vulnerability.Provider
	vulnerability.EOLChecker
	reader          *pagedReader
	discovery       *advisoryGroups
	discoveryFailed bool
}

func newPagedProvider(ctx context.Context, reader v6.Reader, dbFile *os.File) *pagedProvider {
	db := reader.(interface{ GetDB() *gorm.DB }).GetDB().WithContext(ctx)
	paged := &pagedReader{slimReader: slimReader{Reader: reader, db: db}, ctx: ctx, dbFile: dbFile}
	provider := v6.NewVulnerabilityProvider(paged)
	return &pagedProvider{Provider: provider, EOLChecker: provider.(vulnerability.EOLChecker), reader: paged}
}

func (p *pagedProvider) FindVulnerabilities(criteria ...vulnerability.Criteria) ([]vulnerability.Vulnerability, error) {
	if err := p.reader.ctx.Err(); err != nil {
		return nil, err
	}
	if p.reader.wide {
		return nil, errWideQuery
	}
	if err := search.ValidateCriteria(criteria); err != nil {
		return nil, err
	}
	var out []vulnerability.Vulnerability
	for _, branch := range search.CriteriaIterator(criteria) {
		hasCPE := slices.ContainsFunc(branch, func(c vulnerability.Criteria) bool {
			_, ok := c.(*search.CPECriteria)
			return ok
		})
		// Grype returns package records before CPE records and caches metadata
		// by advisory ID separately for each source and criteria branch.
		for _, cpeSource := range []bool{false, true} {
			if cpeSource && !hasCPE {
				break
			}
			p.reader.cpeSource = cpeSource
			p.reader.nextPage = nil
			metadataByID := make(map[string]*findingMetadata)
			withCache := append([]vulnerability.Criteria{search.ByFunc(func(v vulnerability.Vulnerability) (bool, string, error) {
				if p.discovery != nil {
					p.discovery.add(v)
					return true, "", nil
				}
				// Visit every converted record before Grype's remaining predicates,
				// including the first record for an ID even if it is filtered out.
				if v.Metadata != nil && metadataByID[v.ID] == nil {
					metadataByID[v.ID] = &findingMetadata{namespace: v.Metadata.Namespace, severity: v.Metadata.Severity}
				}
				return true, "", nil
			})}, branch...)

			for {
				p.reader.more = false
				page, err := p.Provider.FindVulnerabilities(withCache...)
				if err != nil {
					p.reader.nextPage = nil
					if p.discovery != nil {
						p.discoveryFailed = true
					}
					return nil, err
				}
				if p.discovery != nil {
					// Run Grype's predicates, without retaining their results
					// for matchers whose queries depend only on package inputs.
					if !p.reader.more {
						break
					}
					continue
				}
				for i := range page {
					v := &page[i]
					if v.Metadata != nil {
						v.Reference.Internal = metadataByID[v.ID]
						v.Metadata = nil
					}
					if c := v.Constraint; c != nil {
						v.Constraint = deferredConstraint{raw: c.Value(), format: c.Format(), display: c.String()}
					}
				}
				out = append(out, page...)
				if !p.reader.more {
					break
				}
			}
			p.reader.nextPage = nil
		}
	}
	return out, nil
}

// Keep only the original range and format while matchers reconcile records.
// Parsing and comparison still use Grype's comparator for that format.
type deferredConstraint struct {
	raw     string
	format  version.Format
	display string
}

func (c deferredConstraint) Value() string          { return c.raw }
func (c deferredConstraint) Format() version.Format { return c.format }
func (c deferredConstraint) String() string         { return c.display }

func (c deferredConstraint) Satisfied(v *version.Version) (bool, error) {
	constraint, err := version.GetConstraint(c.raw, c.format)
	if err != nil {
		return false, err
	}
	return constraint.Satisfied(v)
}

type findingMetadata struct {
	namespace string
	severity  string
}

func (p *pagedProvider) VulnerabilityMetadata(ref vulnerability.Reference) (*vulnerability.Metadata, error) {
	if m, ok := ref.Internal.(*findingMetadata); ok {
		return &vulnerability.Metadata{ID: ref.ID, Namespace: m.namespace, Severity: m.severity}, nil
	}
	return p.Provider.VulnerabilityMetadata(ref)
}

type pagedReader struct {
	slimReader
	ctx       context.Context
	dbFile    *os.File
	pagesRead int
	cpeSource bool
	more      bool
	nextPage  any
	checkSize bool
	wide      bool
	part      int
	buckets   map[v6.ID]int
}

func (r *pagedReader) dropCache() {
	dropPageCache(r.dbFile)
	r.pagesRead = 0
}

func (r *pagedReader) GetAffectedPackages(spec *v6.PackageSpecifier, opts *v6.GetPackageOptions) ([]v6.AffectedPackageHandle, error) {
	if r.cpeSource {
		return nil, nil
	}
	return readHandlePage(r, func() ([]v6.AffectedPackageHandle, error) {
		config := *opts
		config.PreloadBlob = false
		return r.Reader.GetAffectedPackages(spec, &config)
	}, func(h *v6.AffectedPackageHandle) handleFields {
		return handleFields{h.VulnerabilityID, h.BlobID, &h.BlobValue}
	})
}

func (r *pagedReader) GetUnaffectedPackages(spec *v6.PackageSpecifier, opts *v6.GetPackageOptions) ([]v6.UnaffectedPackageHandle, error) {
	if r.cpeSource {
		return nil, nil
	}
	return readHandlePage(r, func() ([]v6.UnaffectedPackageHandle, error) {
		config := *opts
		config.PreloadBlob = false
		return r.Reader.GetUnaffectedPackages(spec, &config)
	}, func(h *v6.UnaffectedPackageHandle) handleFields {
		return handleFields{h.VulnerabilityID, h.BlobID, &h.BlobValue}
	})
}

func (r *pagedReader) GetAffectedCPEs(spec *cpe.Attributes, opts *v6.GetCPEOptions) ([]v6.AffectedCPEHandle, error) {
	if !r.cpeSource {
		return nil, nil
	}
	return readHandlePage(r, func() ([]v6.AffectedCPEHandle, error) {
		config := *opts
		config.PreloadBlob = false
		return r.Reader.GetAffectedCPEs(spec, &config)
	}, func(h *v6.AffectedCPEHandle) handleFields {
		return handleFields{h.VulnerabilityID, h.BlobID, &h.BlobValue}
	})
}

func (r *pagedReader) GetUnaffectedCPEs(spec *cpe.Attributes, opts *v6.GetCPEOptions) ([]v6.UnaffectedCPEHandle, error) {
	if !r.cpeSource {
		return nil, nil
	}
	return readHandlePage(r, func() ([]v6.UnaffectedCPEHandle, error) {
		config := *opts
		config.PreloadBlob = false
		return r.Reader.GetUnaffectedCPEs(spec, &config)
	}, func(h *v6.UnaffectedCPEHandle) handleFields {
		return handleFields{h.VulnerabilityID, h.BlobID, &h.BlobValue}
	})
}

type handleFields struct {
	vulnerabilityID v6.ID
	blobID          v6.ID
	blob            **v6.PackageBlob
}

func readHandlePage[T any](r *pagedReader, query func() ([]T, error), fields func(*T) handleFields) ([]T, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	selection, ok := r.nextPage.([]T)
	if !ok {
		// The real reader still runs the exact OS, alias, package and CPE queries.
		var err error
		selection, err = query()
		if err != nil {
			return nil, err
		}
		if r.checkSize && len(selection) > wideQuerySize {
			r.wide = true
			return nil, errWideQuery
		}
		if r.buckets != nil {
			selection = slices.DeleteFunc(selection, func(h T) bool {
				bucket, ok := r.buckets[fields(&h).vulnerabilityID]
				return !ok || bucket != r.part
			})
		}
	}
	size := min(len(selection), handlePageSize)
	// Clone so hydration cannot pin earlier pages in the selection's backing array.
	page := slices.Clone(selection[:size])
	r.more = size < len(selection)
	if r.more {
		r.nextPage = selection[size:]
	} else {
		r.nextPage = nil
	}
	if len(page) == 0 {
		return nil, nil
	}
	// A single package can page through thousands of records.
	if r.pagesRead == 16 {
		r.dropCache()
	}
	r.pagesRead++
	ids := make([]v6.ID, 0, len(page))
	for i := range page {
		id := fields(&page[i]).blobID
		if id != 0 && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	var rows []v6.Blob
	if len(ids) != 0 {
		if err := r.db.Where("id IN ?", ids).Find(&rows).Error; err != nil {
			return nil, err
		}
	}
	blobs := make(map[v6.ID]*v6.PackageBlob, len(rows))
	for _, row := range rows {
		if row.Value == "" {
			continue
		}
		var blob v6.PackageBlob
		if err := json.Unmarshal([]byte(row.Value), &blob); err != nil {
			return nil, fmt.Errorf("decode package blob %d: %w", row.ID, err)
		}
		blobs[row.ID] = &blob
	}
	for i := range page {
		f := fields(&page[i])
		*f.blob = blobs[f.blobID]
	}
	return page, nil
}

// Keep each advisory and all connected aliases in a single matcher run.
// Grype can then reconcile NAK, CPE, upstream and distro results normally.
type advisoryGroups struct {
	names   map[string]int
	parents []int
	records map[v6.ID]int
}

func (g *advisoryGroups) nameIndex(name string) int {
	if index, ok := g.names[name]; ok {
		return index
	}
	index := len(g.parents)
	g.names[name] = index
	g.parents = append(g.parents, index)
	return index
}

func (g *advisoryGroups) root(i int) int {
	for g.parents[i] != i {
		g.parents[i] = g.parents[g.parents[i]]
		i = g.parents[i]
	}
	return i
}

func (g *advisoryGroups) add(v vulnerability.Vulnerability) {
	handle := v.Reference.Internal.(*v6.VulnerabilityHandle)
	primary := g.nameIndex(v.ID)
	g.records[handle.ID] = primary
	for _, alias := range v.RelatedVulnerabilities {
		aliasIndex := g.nameIndex(alias.ID)
		g.parents[g.root(aliasIndex)] = g.root(primary)
	}
}

func (g *advisoryGroups) partition() (map[v6.ID]int, int) {
	const recordsPerBatch = 768
	batches := max(1, (len(g.records)+recordsPerBatch-1)/recordsPerBatch)
	roots := make(map[int]int)
	for i := range g.parents {
		root := g.root(i)
		if _, ok := roots[root]; !ok {
			roots[root] = len(roots) % batches
		}
	}
	// The row-index map becomes the batch lookup, freeing the identity graph.
	for id, i := range g.records {
		g.records[id] = roots[g.root(i)]
	}
	return g.records, batches
}
