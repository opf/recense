package matcher

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/format/syftjson/model"
)

type jsonSpan struct{ start, end int64 }

type sbomArtifact struct {
	jsonSpan
	files        jsonSpan
	id           string
	metadataType string
}

func (a sbomArtifact) copyTo(out *bytes.Buffer, input io.ReaderAt, explicitOwnership bool) error {
	// Grype only reconstructs ownership from file lists if the SBOM has no
	// ownership relationships linking packages. RPM/DPKG matching otherwise
	// needs the remaining typed metadata, such as source and architecture.
	if explicitOwnership && a.files != (jsonSpan{}) {
		switch a.metadataType {
		case "dpkg-db-entry", "dpkg-archive-entry", "rpm-db-entry", "rpm-archive":
			if _, err := io.Copy(out, io.NewSectionReader(input, a.start, a.files.start-a.start)); err != nil {
				return err
			}
			out.WriteString("[]")
			a.start = a.files.end
		}
	}
	_, err := io.Copy(out, io.NewSectionReader(input, a.start, a.end-a.start))
	return err
}

func hasExplicitOwnership(input io.ReaderAt, span jsonSpan, artifacts []sbomArtifact) (bool, error) {
	ids := make(map[string]bool, len(artifacts))
	for _, a := range artifacts {
		if a.id != "" {
			ids[a.id] = true
		}
	}
	found := errors.New("found a package ownership relationship")
	err := forEachArrayValue(input, span, func(raw json.RawMessage) error {
		var r model.Relationship
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		if r.Type == string(artifact.OwnershipByFileOverlapRelationship) && ids[r.Parent] && ids[r.Child] {
			return found
		}
		return nil
	})
	if err == found {
		return true, nil
	}
	return false, err
}

// sbomSections validates the JSON and records byte ranges without buffering
// whole arrays. Section readers then allow input fields in any order.
func sbomSections(input io.Reader) (map[string]jsonSpan, []sbomArtifact, error) {
	decoder := json.NewDecoder(input)
	decoder.UseNumber()
	if err := expectToken(decoder, json.Delim('{')); err != nil {
		return nil, nil, err
	}
	sections := make(map[string]jsonSpan)
	var artifacts []sbomArtifact
	var raw json.RawMessage
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return nil, nil, err
		}
		field := strings.ToLower(key.(string))
		switch field {
		case "schema", "distro":
			if err := decoder.Decode(&raw); err != nil {
				return nil, nil, err
			}
			end := decoder.InputOffset()
			sections[field] = jsonSpan{end - int64(len(raw)), end}
		case "artifacts":
			artifacts, err = scanArtifacts(decoder, &raw)
			if err != nil {
				return nil, nil, err
			}
		default:
			token, err := decoder.Token()
			if err != nil {
				return nil, nil, err
			}
			start := decoder.InputOffset() - 1
			if err := skipContainer(decoder, token, &raw); err != nil {
				return nil, nil, err
			}
			if field == "artifactrelationships" {
				if token == nil {
					delete(sections, field)
					continue
				}
				if token != json.Delim('[') {
					return nil, nil, fmt.Errorf("expected array for SBOM field %q", field)
				}
				sections[field] = jsonSpan{start, decoder.InputOffset()}
			}
		}
	}
	if err := expectToken(decoder, json.Delim('}')); err != nil {
		return nil, nil, err
	}
	if _, err := decoder.Token(); err == nil {
		return nil, nil, errors.New("unexpected data after SBOM object")
	} else if err != io.EOF {
		return nil, nil, err
	}
	if artifacts == nil {
		return nil, nil, errors.New("SBOM is missing artifacts")
	}
	return sections, artifacts, nil
}

func scanArtifacts(decoder *json.Decoder, raw *json.RawMessage) ([]sbomArtifact, error) {
	token, err := decoder.Token()
	if err != nil || token == nil {
		return nil, err
	}
	if token != json.Delim('[') {
		return nil, fmt.Errorf("expected SBOM artifacts array, got %v", token)
	}
	artifacts := make([]sbomArtifact, 0)
	for decoder.More() {
		if err := expectToken(decoder, json.Delim('{')); err != nil {
			return nil, err
		}
		a := sbomArtifact{jsonSpan: jsonSpan{start: decoder.InputOffset() - 1}}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			switch strings.ToLower(key.(string)) {
			case "id":
				err = decoder.Decode(&a.id)
			case "metadatatype":
				err = decoder.Decode(&a.metadataType)
			case "metadata":
				a.files, err = findPackageFiles(decoder, raw)
			default:
				err = decoder.Decode(raw)
			}
			if err != nil {
				return nil, err
			}
		}
		if err := expectToken(decoder, json.Delim('}')); err != nil {
			return nil, err
		}
		a.end = decoder.InputOffset()
		artifacts = append(artifacts, a)
	}
	return artifacts, expectToken(decoder, json.Delim(']'))
}

func findPackageFiles(decoder *json.Decoder, raw *json.RawMessage) (jsonSpan, error) {
	token, err := decoder.Token()
	if err != nil {
		return jsonSpan{}, err
	}
	if token != json.Delim('{') {
		return jsonSpan{}, skipContainer(decoder, token, raw)
	}
	var files jsonSpan
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return jsonSpan{}, err
		}
		if !strings.EqualFold(key.(string), "files") {
			if err := decoder.Decode(raw); err != nil {
				return jsonSpan{}, err
			}
			continue
		}
		token, err := decoder.Token()
		if err != nil {
			return jsonSpan{}, err
		}
		start := decoder.InputOffset() - 1
		if err := skipContainer(decoder, token, raw); err != nil {
			return jsonSpan{}, err
		}
		if token == json.Delim('[') {
			files = jsonSpan{start, decoder.InputOffset()}
		}
	}
	return files, expectToken(decoder, json.Delim('}'))
}

func skipContainer(decoder *json.Decoder, token json.Token, raw *json.RawMessage) error {
	if token != json.Delim('[') && token != json.Delim('{') {
		return nil
	}
	for decoder.More() {
		if token == json.Delim('{') {
			if _, err := decoder.Token(); err != nil {
				return err
			}
		}
		if err := decoder.Decode(raw); err != nil {
			return err
		}
	}
	_, err := decoder.Token()
	return err
}

func forEachArrayValue(input io.ReaderAt, span jsonSpan, visit func(json.RawMessage) error) error {
	if span == (jsonSpan{}) {
		return nil
	}
	decoder := json.NewDecoder(io.NewSectionReader(input, span.start, span.end-span.start))
	first, err := decoder.Token()
	if err != nil || first == nil {
		return err
	}
	if first != json.Delim('[') {
		return fmt.Errorf("expected SBOM array, got %v", first)
	}
	var raw json.RawMessage
	for decoder.More() {
		if err := decoder.Decode(&raw); err != nil {
			return err
		}
		if err := visit(raw); err != nil {
			return err
		}
	}
	return expectToken(decoder, json.Delim(']'))
}

func expectToken(decoder *json.Decoder, want json.Delim) error {
	got, err := decoder.Token()
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("expected %q, got %v", want, got)
	}
	return nil
}
