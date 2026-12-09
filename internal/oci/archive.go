package oci

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

type ociArchive struct {
	ctx  context.Context
	file *os.File
	size int64
}

func openOCIArchive(ctx context.Context, file *os.File, platform v1.Platform) (v1.Image, v1.Hash, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, v1.Hash{}, err
	}
	if !info.Mode().IsRegular() {
		return nil, v1.Hash{}, errors.New("OCI archive must be a regular file")
	}
	source := &ociArchive{ctx: ctx, file: file, size: info.Size()}
	data, err := source.metadata("index.json", nil)
	if err != nil {
		return nil, v1.Hash{}, fmt.Errorf("read OCI archive index: %w", err)
	}
	index, err := v1.ParseIndexManifest(bytes.NewReader(data))
	if err != nil {
		return nil, v1.Hash{}, err
	}
	return selectImage(ctx, &archiveIndex{source, index}, platform, true, 0)
}

// Locate an archive member with a seekable tar reader so skipping other blobs
// requires no copying. Separate section readers keep layer opens independent.
func (a *ociArchive) member(name string) (*io.SectionReader, error) {
	section := io.NewSectionReader(a.file, 0, a.size)
	reader := tar.NewReader(section)
	for {
		if err := a.ctx.Err(); err != nil {
			return nil, err
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("OCI archive missing member %q", name)
		}
		if err != nil {
			return nil, err
		}
		clean, err := archivePath(header.Name)
		if err != nil {
			return nil, err
		}
		if clean != name {
			continue
		}
		if header.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("OCI archive member %q is not a regular file", name)
		}
		for key := range header.PAXRecords {
			if strings.HasPrefix(key, "GNU.sparse.") {
				return nil, fmt.Errorf("OCI archive member %q is sparse", name)
			}
		}
		offset, err := section.Seek(0, io.SeekCurrent)
		if err != nil {
			return nil, err
		}
		if header.Size > a.size-offset {
			return nil, io.ErrUnexpectedEOF
		}
		return io.NewSectionReader(a.file, offset, header.Size), nil
	}
}

func (a *ociArchive) metadata(name string, descriptor *v1.Descriptor) ([]byte, error) {
	member, err := a.member(name)
	if err != nil {
		return nil, err
	}
	if member.Size() > maxMetadataBytes {
		return nil, errors.New("OCI archive metadata exceeds size limit")
	}
	data, err := io.ReadAll(ctxReader{a.ctx, member})
	if err != nil {
		return nil, err
	}
	if descriptor != nil {
		if err := verifyArchiveBlob(a.ctx, bytes.NewReader(data), *descriptor); err != nil {
			return nil, err
		}
	}
	return data, nil
}

func verifyArchiveBlob(ctx context.Context, content io.Reader, descriptor v1.Descriptor) error {
	hash, err := v1.Hasher(descriptor.Digest.Algorithm)
	if err != nil {
		return err
	}
	count, err := io.Copy(hash, ctxReader{ctx, content})
	if err != nil {
		return err
	}
	if count != descriptor.Size || fmt.Sprintf("%x", hash.Sum(nil)) != descriptor.Digest.Hex {
		return fmt.Errorf("%w: OCI archive blob size or digest mismatch: %s", ErrDigestMismatch, descriptor.Digest)
	}
	return nil
}

func blobPath(digest v1.Hash) string {
	return "blobs/" + digest.Algorithm + "/" + digest.Hex
}

type archiveIndex struct {
	archive  *ociArchive
	manifest *v1.IndexManifest
}

func (i *archiveIndex) IndexManifest() (*v1.IndexManifest, error) {
	return i.manifest, nil
}

func (i *archiveIndex) manifestBlob(digest v1.Hash) ([]byte, types.MediaType, error) {
	for _, d := range i.manifest.Manifests {
		if d.Digest == digest {
			data, err := i.archive.metadata(blobPath(digest), &d)
			return data, d.MediaType, err
		}
	}
	return nil, "", fmt.Errorf("missing OCI manifest descriptor %s", digest)
}

func (i *archiveIndex) childIndex(digest v1.Hash) (imageIndex, error) {
	data, _, err := i.manifestBlob(digest)
	if err != nil {
		return nil, err
	}
	manifest, err := v1.ParseIndexManifest(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return &archiveIndex{i.archive, manifest}, nil
}

func (i *archiveIndex) Image(digest v1.Hash) (v1.Image, error) {
	data, mediaType, err := i.manifestBlob(digest)
	if err != nil {
		return nil, err
	}
	manifest, err := v1.ParseManifest(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return partial.CompressedToImage(&archiveImage{i.archive, data, mediaType, manifest})
}

type archiveImage struct {
	archive   *ociArchive
	raw       []byte
	mediaType types.MediaType
	manifest  *v1.Manifest
}

func (i *archiveImage) RawManifest() ([]byte, error)        { return i.raw, nil }
func (i *archiveImage) MediaType() (types.MediaType, error) { return i.mediaType, nil }
func (i *archiveImage) Manifest() (*v1.Manifest, error)     { return i.manifest, nil }

func (i *archiveImage) RawConfigFile() ([]byte, error) {
	config := i.manifest.Config
	return i.archive.metadata(blobPath(config.Digest), &config)
}

func (i *archiveImage) LayerByDigest(digest v1.Hash) (partial.CompressedLayer, error) {
	for _, d := range i.manifest.Layers {
		if d.Digest == digest {
			return &archiveLayer{i.archive, d}, nil
		}
	}
	return nil, fmt.Errorf("missing OCI layer descriptor %s", digest)
}

type archiveLayer struct {
	archive *ociArchive
	desc    v1.Descriptor
}

func (l *archiveLayer) Digest() (v1.Hash, error)            { return l.desc.Digest, nil }
func (l *archiveLayer) Size() (int64, error)                { return l.desc.Size, nil }
func (l *archiveLayer) MediaType() (types.MediaType, error) { return l.desc.MediaType, nil }

func (l *archiveLayer) Compressed() (io.ReadCloser, error) {
	member, err := l.archive.member(blobPath(l.desc.Digest))
	if err != nil {
		return nil, err
	}
	if err := verifyArchiveBlob(l.archive.ctx, member, l.desc); err != nil {
		return nil, err
	}
	if _, err := member.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return io.NopCloser(member), nil
}
