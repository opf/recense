package matcher

import (
	"encoding/json"
	"io"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cpe"
	"github.com/anchore/syft/syft/file"
)

// Keep the kernel module catalog's large CPE and location collections on disk.
type packagePayload struct {
	CPEs      []cpe.CPE       `json:"cpes,omitempty"`
	Locations []file.Location `json:"locations,omitempty"`
}

type packageStore struct {
	file    *scanFile
	encoder *json.Encoder
	spans   map[artifact.ID]jsonSpan
}

func newPackageStore(file *scanFile) *packageStore {
	return &packageStore{file: file, encoder: json.NewEncoder(file), spans: make(map[artifact.ID]jsonSpan)}
}

func (s *packageStore) add(id artifact.ID, payload packagePayload) error {
	start, err := s.file.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if err := s.encoder.Encode(payload); err != nil {
		return err
	}
	end, err := s.file.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	s.spans[id] = jsonSpan{start, end}
	return nil
}

func (s *packageStore) get(id artifact.ID) (packagePayload, error) {
	var payload packagePayload
	if span, ok := s.spans[id]; ok {
		err := json.NewDecoder(io.NewSectionReader(s.file, span.start, span.end-span.start)).Decode(&payload)
		return payload, err
	}
	return payload, nil
}
