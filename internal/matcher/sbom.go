package matcher

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/syftjson"
	"github.com/anchore/syft/syft/format/syftjson/model"
	syftPkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

func loadPackages(input *scanFile, payloads *packageStore) ([]pkg.Package, int, error) {
	sections, artifacts, err := sbomSections(input)
	if err != nil {
		return nil, 0, err
	}

	readField := func(key string) ([]byte, error) {
		span, ok := sections[key]
		if !ok {
			return []byte("null"), nil
		}
		return io.ReadAll(io.NewSectionReader(input, span.start, span.end-span.start))
	}
	schema, err := readField("schema")
	if err != nil {
		return nil, 0, err
	}
	release, err := readField("distro")
	if err != nil {
		return nil, 0, err
	}

	// Decode bounded batches with Syft itself to preserve IDs, location normalization,
	// metadata types, and legacy JSON decoding.
	decoder := syftjson.NewFormatDecoder()
	decode := func(document []byte) (*sbom.SBOM, error) {
		decoded, _, _, err := decoder.Decode(bytes.NewReader(document))
		return decoded, err
	}
	synthesis := pkg.SynthesisConfig{Distro: pkg.DistroConfig{FixChannels: distro.DefaultFixChannels()}}
	// ProvideFromReader calls distro.FromRelease and applies the CLI's fix
	// channel rules. Feed it only the distro and schema.
	_, pkgContext, _, err := pkg.ProvideFromReader(
		bytes.NewReader(fmt.Appendf(nil, `{"distro":%s,"schema":%s}`, release, schema)),
		pkg.ProviderConfig{SynthesisConfig: synthesis},
	)
	if err != nil {
		return nil, 0, err
	}
	hasOverlap, err := hasExplicitOwnership(input, sections["artifactrelationships"], artifacts)
	if err != nil {
		return nil, 0, err
	}

	const batchBytes = 256 << 10
	catalog := syftPkg.NewCollection()
	var batch bytes.Buffer
	batch.WriteString(`{"artifacts":[`)
	batchCount := 0
	flush := func() error {
		fmt.Fprintf(&batch, `],"schema":%s}`, schema)
		decoded, err := decode(batch.Bytes())
		if err != nil {
			return err
		}
		for _, p := range decoded.Artifacts.Packages.Sorted() {
			p.Licenses = syftPkg.LicenseSet{}
			if _, ok := p.Metadata.(syftPkg.LinuxKernelModule); ok {
				// Grype does not use this metadata for matching or ownership.
				p.Metadata = nil
			}
			if _, staged := payloads.spans[p.ID()]; staged {
				// Let Syft merge any duplicate IDs with their original payloads.
				existing := catalog.Package(p.ID())
				payload, err := payloads.get(p.ID())
				if err != nil {
					return err
				}
				existing.CPEs = payload.CPEs
				if payload.Locations != nil {
					existing.Locations = file.NewLocationSet(payload.Locations...)
				}
				delete(payloads.spans, p.ID())
				catalog.Delete(p.ID())
				catalog.Add(*existing)
			} else if p.Type == syftPkg.LinuxKernelModulePkg && !strings.HasPrefix(p.Name, "rootio-") &&
				catalog.Package(p.ID()) == nil {
				// A Root IO package needs its CPEs during synthesis. Without
				// ownership edges, Grype also needs locations to infer them.
				payload := packagePayload{CPEs: p.CPEs}
				if hasOverlap {
					payload.Locations = p.Locations.ToUnorderedSlice()
					p.Locations = file.LocationSet{}
				}
				if len(payload.CPEs) > 0 || len(payload.Locations) > 0 {
					if err := payloads.add(p.ID(), payload); err != nil {
						return err
					}
				}
				p.CPEs = nil
			}
			catalog.Add(p)
		}

		batch.Reset()
		batch.WriteString(`{"artifacts":[`)
		batchCount = 0
		return nil
	}
	for _, a := range artifacts {
		if batchCount > 0 {
			batch.WriteByte(',')
		}
		if err := a.copyTo(&batch, input, hasOverlap); err != nil {
			return nil, 0, err
		}
		batchCount++
		if batch.Len() >= batchBytes {
			if err := flush(); err != nil {
				return nil, 0, err
			}
		}
	}
	if batchCount > 0 {
		if err := flush(); err != nil {
			return nil, 0, err
		}
	}

	var relationships []artifact.Relationship
	if err := forEachArrayValue(input, sections["artifactrelationships"], func(raw json.RawMessage) error {
		var r model.Relationship
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		kind := artifact.RelationshipType(r.Type)
		if kind != artifact.ContainsRelationship && kind != artifact.OwnershipByFileOverlapRelationship {
			return nil
		}
		from, to := packageID(r.Parent), packageID(r.Child)
		if catalog.Package(from.ID()) != nil && catalog.Package(to.ID()) != nil {
			relationships = append(relationships, artifact.Relationship{From: from, To: to, Type: kind})
		}
		return nil
	}); err != nil {
		return nil, 0, err
	}
	packages := pkg.FromCollection(catalog, relationships, synthesis)
	for _, p := range packages {
		p.Distro = pkgContext.Distro
	}
	// Inventory includes every artifact, including packages excluded from matching.
	return pkg.FromPtrs(slices.DeleteFunc(packages, excludeOwnedPackage)), len(artifacts), nil
}

type packageID artifact.ID

func (id packageID) ID() artifact.ID { return artifact.ID(id) }

// Mirrors grype/pkg.removePackagesByOverlap, which pkg.Provide calls after
// FromCollection and distro assignment.
func excludeOwnedPackage(p *pkg.Package) bool {
	for _, owner := range p.RelatedPackages[artifact.OwnershipByFileOverlapRelationship] {
		if owner.Distro == nil || (!strings.HasPrefix(owner.Version, p.Version) && !strings.HasPrefix(p.Version, owner.Version)) {
			continue
		}
		if p.Type == syftPkg.BinaryPkg {
			return true
		}
		if isOSPackage(owner) && !isOSPackage(p) && hasComprehensiveFeed(owner.Distro) {
			return true
		}
	}
	return false
}

func isOSPackage(p *pkg.Package) bool {
	switch p.Type {
	case syftPkg.DebPkg, syftPkg.RpmPkg, syftPkg.PortagePkg, syftPkg.AlpmPkg, syftPkg.ApkPkg:
		return true
	default:
		return false
	}
}

func hasComprehensiveFeed(d *distro.Distro) bool {
	if d.Type == distro.AmazonLinux {
		return false
	}
	for _, name := range []distro.Type{distro.ArchLinux, distro.Azure, distro.Debian, distro.Mariner, distro.RedHat, distro.SLES, distro.Ubuntu} {
		if strings.EqualFold(d.Name(), string(name)) || slices.ContainsFunc(d.IDLike, func(id string) bool { return strings.EqualFold(id, string(name)) }) {
			return true
		}
	}
	return false
}
