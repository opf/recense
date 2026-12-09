package catalog

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"sort"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/syftjson"
	"github.com/anchore/syft/syft/format/syftjson/model"
	syftPkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/opf/recense/internal/protocol"
)

func writeSBOM(
	ctx context.Context,
	out string,
	result *sbom.SBOM,
	moduleOwners map[string][]artifact.ID,
	loadModules func(context.Context) (*sbom.SBOM, error),
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(out), ".recense-sbom-*.json")
	if err != nil {
		return fmt.Errorf("create SBOM output: %w", err)
	}
	defer os.Remove(f.Name())

	writer := bufio.NewWriterSize(&flushingFileWriter{file: f}, indexBufferSize)
	err = encodeSBOM(ctx, writer, result, moduleOwners, loadModules)
	if err := errors.Join(err, writer.Flush(), closeWrittenFile(f)); err != nil {
		return fmt.Errorf("write SBOM: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), out); err != nil {
		return fmt.Errorf("publish SBOM: %w", err)
	}
	return nil
}

// Syft's encoder and ToFormatModel materialize a full second copy of the SBOM
// in memory. Stream packages one at a time and release them before encoding
// relationships (or running the optional kernel-module pass) so heap usage
// stays bounded on large hosts.
func encodeSBOM(
	ctx context.Context,
	w *bufio.Writer,
	result *sbom.SBOM,
	moduleOwners map[string][]artifact.ID,
	loadModules func(context.Context) (*sbom.SBOM, error),
) error {
	cfg := syftjson.DefaultEncoderConfig()
	meta := syftjson.ToFormatModel(sbom.SBOM{
		Source:     result.Source,
		Descriptor: result.Descriptor,
		Artifacts: sbom.Artifacts{
			LinuxDistribution: result.Artifacts.LinuxDistribution,
		},
	}, cfg)

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := w.WriteByte('{'); err != nil {
		return err
	}

	if _, err := w.WriteString("\"artifacts\":["); err != nil {
		return err
	}
	written, err := encodePackages(ctx, w, enc, result, false, nil, nil)
	if err != nil {
		return err
	}
	rels := extractRelationships(result)
	result = nil
	runtime.GC()
	debug.FreeOSMemory()

	if loadModules != nil {
		modResult, err := loadModules(ctx)
		if err != nil {
			return err
		}
		if _, err := encodePackages(ctx, w, enc, modResult, written > 0, moduleOwners, &rels); err != nil {
			return err
		}
		modResult.Relationships = nil
		modResult = nil
		moduleOwners = nil
		runtime.GC()
		debug.FreeOSMemory()
	}
	if err := w.WriteByte(']'); err != nil {
		return err
	}

	if err := encodeRelationshipModels(ctx, w, enc, rels); err != nil {
		return err
	}
	for _, field := range []struct {
		key   string
		value any
	}{
		{",\"source\":", meta.Source},
		{",\"distro\":", meta.Distro},
		{",\"descriptor\":", meta.Descriptor},
		{",\"schema\":", meta.Schema},
	} {
		if _, err := w.WriteString(field.key); err != nil {
			return err
		}
		if err := enc.Encode(field.value); err != nil {
			return err
		}
	}
	_, err = w.WriteString("}\n")
	return err
}

func encodePackages(
	ctx context.Context,
	w *bufio.Writer,
	enc *json.Encoder,
	result *sbom.SBOM,
	hasPrior bool,
	moduleOwners map[string][]artifact.ID,
	rels *[]model.Relationship,
) (int, error) {
	if result == nil || result.Artifacts.Packages == nil {
		return 0, nil
	}
	locationSorter := file.LocationSorter(nil)
	pkgs := result.Artifacts.Packages.Sorted()
	result.Artifacts.Packages = nil
	modulesOnly := rels != nil
	count := 0
	for i := range pkgs {
		if err := ctx.Err(); err != nil {
			return count, err
		}
		p := pkgs[i]
		pkgs[i] = syftPkg.Package{}
		if modulesOnly && p.Type != syftPkg.LinuxKernelModulePkg {
			continue
		}
		if hasPrior || count > 0 {
			if err := w.WriteByte(','); err != nil {
				return count, err
			}
		}
		if modulesOnly && len(moduleOwners) > 0 {
			appendModuleOverlapRelationships(p, moduleOwners, rels)
		}
		pkgModel := toPackageModel(p, locationSorter)
		if err := enc.Encode(&pkgModel); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

func appendModuleOverlapRelationships(p syftPkg.Package, moduleOwners map[string][]artifact.ID, rels *[]model.Relationship) {
	childID := p.ID()
	filesByOwner := make(map[artifact.ID]map[string]struct{})
	for _, loc := range p.Locations.ToSlice() {
		for _, name := range [...]string{loc.FullNestedPath(), loc.AccessPath} {
			for _, ownerID := range moduleOwners[name] {
				if ownerID == childID {
					continue
				}
				if filesByOwner[ownerID] == nil {
					filesByOwner[ownerID] = make(map[string]struct{})
				}
				filesByOwner[ownerID][name] = struct{}{}
			}
		}
	}
	for ownerID, owned := range filesByOwner {
		files := make([]string, 0, len(owned))
		for name := range owned {
			files = append(files, name)
		}
		sort.Strings(files)
		*rels = append(*rels, model.Relationship{
			Parent:   string(ownerID),
			Child:    string(childID),
			Type:     string(artifact.OwnershipByFileOverlapRelationship),
			Metadata: ownershipByFilesMetadata{Files: files},
		})
	}
}

type ownershipByFilesMetadata struct {
	Files []string `json:"files"`
}

func toPackageModel(p syftPkg.Package, locationSorter func(a, b file.Location) int) model.Package {
	cpes := make([]model.CPE, len(p.CPEs))
	for i, c := range p.CPEs {
		cpes[i] = model.CPE{
			Value:  c.Attributes.String(),
			Source: c.Source.String(),
		}
	}
	licenses := make([]model.License, 0)
	if !p.Licenses.Empty() {
		for _, l := range p.Licenses.ToSlice() {
			urls := l.URLs
			if urls == nil {
				urls = []string{}
			}
			licenses = append(licenses, model.License{
				Value:          l.Value,
				SPDXExpression: l.SPDXExpression,
				Contents:       l.Contents,
				Type:           l.Type,
				URLs:           urls,
				Locations:      toLocationsModel(l.Locations, locationSorter),
			})
		}
	}
	return model.Package{
		PackageBasicData: model.PackageBasicData{
			ID:        string(p.ID()),
			Name:      p.Name,
			Version:   p.Version,
			Type:      p.Type,
			FoundBy:   p.FoundBy,
			Locations: toLocationsModel(p.Locations, locationSorter),
			Licenses:  licenses,
			Language:  p.Language,
			CPEs:      cpes,
			PURL:      p.PURL,
		},
		PackageCustomData: model.PackageCustomData{
			MetadataType: syftjson.MetadataType(p.Metadata),
			Metadata:     p.Metadata,
		},
	}
}

func toLocationsModel(locations file.LocationSet, locationSorter func(a, b file.Location) int) []file.Location {
	if locations.Empty() {
		return []file.Location{}
	}
	return locations.ToSlice(locationSorter)
}

func extractRelationships(result *sbom.SBOM) []model.Relationship {
	rels := make([]model.Relationship, len(result.Relationships))
	for i, r := range result.Relationships {
		rels[i] = model.Relationship{
			Parent:   string(r.From.ID()),
			Child:    string(r.To.ID()),
			Type:     string(r.Type),
			Metadata: r.Data,
		}
		result.Relationships[i] = artifact.Relationship{}
	}
	result.Relationships = nil
	return rels
}

func encodeRelationshipModels(ctx context.Context, w *bufio.Writer, enc *json.Encoder, rels []model.Relationship) error {
	sort.Slice(rels, func(i, j int) bool {
		if rels[i].Parent != rels[j].Parent {
			return rels[i].Parent < rels[j].Parent
		}
		if rels[i].Child != rels[j].Child {
			return rels[i].Child < rels[j].Child
		}
		return rels[i].Type < rels[j].Type
	})
	rels = compactEvidence(rels)
	return encodeArray(ctx, w, enc, ",\"artifactRelationships\":", rels)
}

func encodeArray[T any](ctx context.Context, w *bufio.Writer, enc *json.Encoder, key string, values []T) error {
	if _, err := w.WriteString(key + "["); err != nil {
		return err
	}
	var zero T
	for i := range values {
		if err := ctx.Err(); err != nil {
			return err
		}
		if i > 0 {
			if err := w.WriteByte(','); err != nil {
				return err
			}
		}
		if err := enc.Encode(&values[i]); err != nil {
			return err
		}
		values[i] = zero
	}
	return w.WriteByte(']')
}

// Syft sorts relationships by endpoints and type. Compact duplicate evidence
// in place while preserving separate annotations on the same pair of endpoints.
func compactEvidence(edges []model.Relationship) []model.Relationship {
	retained := edges[:0]
	first := 0
	for _, edge := range edges {
		if len(retained) == 0 || !sameEdge(retained[first], edge) {
			first = len(retained)
		}
		duplicate := false
		if edge.Type == string(artifact.EvidentByRelationship) {
			for _, previous := range retained[first:] {
				if reflect.DeepEqual(previous.Metadata, edge.Metadata) {
					duplicate = true
					break
				}
			}
		}
		if !duplicate {
			retained = append(retained, edge)
		}
	}
	clear(edges[len(retained):])
	return retained
}

func sameEdge(a, b model.Relationship) bool {
	return a.Parent == b.Parent && a.Child == b.Child && a.Type == b.Type
}

// StreamSBOMPackages emits packages in file order. The returned count includes
// each record accepted by emit, even if a later record or read fails.
func StreamSBOMPackages(sbomPath string, emit func(protocol.PackageRecord) error) (count int, err error) {
	f, err := os.Open(sbomPath)
	if err != nil {
		return 0, fmt.Errorf("open SBOM: %w", err)
	}
	defer func() { err = errors.Join(err, closeReadOnce(f)) }()

	dec := json.NewDecoder(f)
	dec.UseNumber()
	if err := expectJSONDelimiter(dec, '{'); err != nil {
		return 0, fmt.Errorf("read SBOM: %w", err)
	}
	found := false
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return count, fmt.Errorf("read SBOM field: %w", err)
		}
		if key != "artifacts" {
			if err := skipJSONValue(dec); err != nil {
				return count, fmt.Errorf("read SBOM field %q: %w", key, err)
			}
			continue
		}
		if found {
			return count, errors.New("SBOM has multiple artifacts fields")
		}
		found = true
		count, err = streamArtifacts(dec, emit)
		if err != nil {
			return count, err
		}
	}
	if err := expectJSONDelimiter(dec, '}'); err != nil {
		return count, fmt.Errorf("read SBOM: %w", err)
	}
	if !found {
		return count, errors.New("SBOM is missing artifacts")
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			err = errors.New("unexpected data after the SBOM object")
		}
		return count, fmt.Errorf("read SBOM: %w", err)
	}
	return count, nil
}

func streamArtifacts(dec *json.Decoder, emit func(protocol.PackageRecord) error) (int, error) {
	if err := expectJSONDelimiter(dec, '['); err != nil {
		return 0, fmt.Errorf("read SBOM artifacts: %w", err)
	}
	count := 0
	for dec.More() {
		var pkg *struct {
			protocol.PackageRecord
			Locations []struct {
				Path string `json:"path"`
			} `json:"locations"`
		}
		if err := dec.Decode(&pkg); err != nil {
			return count, fmt.Errorf("read SBOM artifact %d: %w", count+1, err)
		}
		if pkg == nil {
			return count, fmt.Errorf("SBOM artifact %d is null", count+1)
		}
		record := pkg.PackageRecord
		record.Paths = make([]string, 0, len(pkg.Locations))
		seenPath := make(map[string]struct{}, len(pkg.Locations))
		for _, location := range pkg.Locations {
			if _, ok := seenPath[location.Path]; ok {
				continue
			}
			seenPath[location.Path] = struct{}{}
			record.Paths = append(record.Paths, location.Path)
		}
		if err := emit(record); err != nil {
			return count, fmt.Errorf("emit SBOM artifact %d: %w", count+1, err)
		}
		count++
	}
	if err := expectJSONDelimiter(dec, ']'); err != nil {
		return count, fmt.Errorf("read SBOM artifacts: %w", err)
	}
	return count, nil
}

func expectJSONDelimiter(dec *json.Decoder, delimiter json.Delim) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if token != delimiter {
		return fmt.Errorf("expected %q, got %v", delimiter, token)
	}
	return nil
}

// Use tokens to skip other fields without buffering whole JSON arrays.
func skipJSONValue(dec *json.Decoder) error {
	depth := 0
	for {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		switch token {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth <= 0 {
			return nil
		}
	}
}
