// Package oci verifies image identity and extracts a platform root filesystem.
package oci

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/opf/recense/internal/protocol"
)

var (
	ErrMaxExtractBytes     = errors.New("image exceeds maximum extracted bytes")
	ErrMaxFiles            = errors.New("image exceeds maximum file count")
	ErrUnsupportedTarEntry = errors.New("unsupported tar entry type")
	ErrUnsafeTarPath       = errors.New("unsafe tar path")
	ErrPlatformMissing     = errors.New("image index has no matching platform")
	ErrDigestMismatch      = errors.New("image digest mismatch")
	ErrUnauthorized        = errors.New("registry authentication failed")
	ErrImageNotFound       = errors.New("image not found in registry")
	ErrRateLimited         = errors.New("registry rate limit exceeded")
)

const maxMetadataBytes = 16 << 20

// DefaultMaxTotalBytes leaves room in the 3 GiB scan volume for catalog files.
const DefaultMaxTotalBytes int64 = 2500 << 20

// ExtractOptions describes the image source, target platform, and extraction limits.
type ExtractOptions struct {
	Reference       string
	Platform        string
	DestDir         string
	DockerConfigDir string
	MaxTotalBytes   int64
	MaxFiles        int
}

// Extract verifies an image and applies its layers in order to DestDir.
func Extract(ctx context.Context, opts ExtractOptions) (*protocol.ImageIdentity, error) {
	if opts.DestDir == "" {
		return nil, errors.New("rootfs destination is required")
	}
	if opts.Platform == "" {
		opts.Platform = "linux/" + runtime.GOARCH
	}
	platform, err := v1.ParsePlatform(opts.Platform)
	if err != nil || platform.OS == "" || platform.Architecture == "" {
		return nil, fmt.Errorf("invalid image platform %q", opts.Platform)
	}
	if opts.MaxTotalBytes < 0 || opts.MaxFiles < 0 {
		return nil, errors.New("image extraction limits must be non-negative")
	}
	if opts.MaxTotalBytes == 0 {
		opts.MaxTotalBytes = DefaultMaxTotalBytes
	}
	if opts.MaxFiles == 0 {
		opts.MaxFiles = 500000
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	kind, archive, _ := strings.Cut(opts.Reference, ":")
	var image v1.Image
	var expected v1.Hash
	switch kind {
	case "docker-archive":
		image, err = tarball.ImageFromPath(archive, nil)
	case "oci-archive":
		file, openErr := os.Open(archive)
		if openErr != nil {
			return nil, openErr
		}
		defer file.Close()
		image, expected, err = openOCIArchive(ctx, file, *platform)
	default:
		image, expected, err = pullImage(ctx, opts, *platform)
	}
	if err != nil {
		return nil, err
	}
	config, manifest, configDigest, err := imageConfig(image, kind == "docker-archive")
	if err != nil {
		return nil, err
	}
	actualPlatform := v1.Platform{OS: config.OS, Architecture: config.Architecture, Variant: config.Variant}
	if !platformMatches(actualPlatform, *platform) {
		return nil, fmt.Errorf("image config platform %s does not match %s", actualPlatform, platform)
	}

	digest := expected
	if expected != (v1.Hash{}) {
		if actual, err := image.Digest(); err != nil {
			return nil, fmt.Errorf("read image manifest digest: %w", classifyRegistryError(err))
		} else if actual != expected {
			return nil, fmt.Errorf("%w: image manifest digest mismatch: got %s, expected %s", ErrDigestMismatch, actual, expected)
		}
	}
	layers, err := image.Layers()
	if err != nil {
		return nil, fmt.Errorf("read image layers: %w", classifyRegistryError(err))
	}
	if len(layers) != len(config.RootFS.DiffIDs) || (manifest != nil && len(layers) != len(manifest.Layers)) {
		return nil, errors.New("image layer count does not match its config")
	}
	if err := os.MkdirAll(opts.DestDir, 0o755); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(opts.DestDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	extractor := layerExtractor{root: root, bytesLeft: opts.MaxTotalBytes, filesLeft: opts.MaxFiles}
	for i, layer := range layers {
		if err := extractor.extract(ctx, layer, config.RootFS.DiffIDs[i]); err != nil {
			return nil, fmt.Errorf("extract image layer %d: %w", i+1, err)
		}
	}
	if kind == "docker-archive" {
		digest, err = image.Digest()
		if err != nil {
			return nil, fmt.Errorf("derive Docker archive manifest digest: %w", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &protocol.ImageIdentity{
		RequestedReference: opts.Reference,
		VerifiedDigest:     digest.String(),
		ConfigDigest:       configDigest.String(),
		Platform:           actualPlatform.String(),
	}, nil
}

func pullImage(ctx context.Context, opts ExtractOptions, platform v1.Platform) (v1.Image, v1.Hash, error) {
	var zero v1.Hash
	ref, err := name.NewDigest(opts.Reference)
	if err != nil || !strings.HasPrefix(ref.DigestStr(), "sha256:") {
		return nil, zero, errors.New("remote image reference requires an explicit @sha256 digest")
	}
	auth, authErr := registryAuth(ctx, ref.Context(), opts.DockerConfigDir)
	if auth == nil {
		return nil, zero, authErr
	}

	puller, err := remote.NewPuller(remote.WithAuth(auth), remote.WithPlatform(platform))
	if err != nil {
		return nil, zero, err
	}
	desc, err := puller.Get(ctx, ref)
	if err != nil {
		return nil, zero, errors.Join(fmt.Errorf("fetch pinned image manifest: %w", classifyRegistryError(err)), authErr)
	}
	expected, err := v1.NewHash(ref.DigestStr())
	if err != nil {
		return nil, zero, err
	}
	digest, _, err := v1.SHA256(bytes.NewReader(desc.Manifest))
	if err != nil || digest != expected || desc.Digest != expected {
		return nil, zero, fmt.Errorf("%w: registry manifest digest does not match the pinned digest", ErrDigestMismatch)
	}
	switch {
	case desc.MediaType.IsIndex():
		index, err := desc.ImageIndex()
		if err != nil {
			return nil, zero, err
		}
		return selectImage(ctx, index, platform, false, 0)
	case desc.MediaType.IsImage():
		image, err := desc.Image()
		return image, expected, err
	default:
		return nil, zero, fmt.Errorf("unsupported image media type %q", desc.MediaType)
	}
}

type imageIndex interface {
	IndexManifest() (*v1.IndexManifest, error)
	Image(v1.Hash) (v1.Image, error)
}

// Use descriptor attributes directly. The registry client's default matching
// assumes linux/amd64 when a platform descriptor is missing.
func selectImage(ctx context.Context, index imageIndex, platform v1.Platform, allowUnlabeled bool, depth int) (v1.Image, v1.Hash, error) {
	var zero v1.Hash
	if err := ctx.Err(); err != nil {
		return nil, zero, err
	}
	if depth >= 8 {
		return nil, zero, errors.New("OCI image indexes nested too deeply")
	}
	manifest, err := index.IndexManifest()
	if err != nil {
		return nil, zero, classifyRegistryError(err)
	}
	for _, descriptor := range manifest.Manifests {
		if descriptor.Platform != nil && !platformMatches(*descriptor.Platform, platform) {
			continue
		}
		if descriptor.Size < 0 || descriptor.Size > maxMetadataBytes || descriptor.Digest.Algorithm != "sha256" {
			continue
		}
		switch {
		case descriptor.MediaType.IsIndex():
			child, err := openChildIndex(index, descriptor.Digest)
			if err != nil {
				return nil, zero, err
			}
			image, digest, err := selectImage(ctx, child, platform, allowUnlabeled, depth+1)
			if !errors.Is(err, ErrPlatformMissing) {
				return image, digest, err
			}
		case descriptor.MediaType.IsImage():
			if descriptor.Platform == nil && !allowUnlabeled {
				continue
			}
			image, err := index.Image(descriptor.Digest)
			if err != nil {
				return nil, zero, classifyRegistryError(err)
			}
			if descriptor.Platform == nil {
				config, _, _, err := imageConfig(image, false)
				if err != nil {
					return nil, zero, err
				}
				if !platformMatches(v1.Platform{OS: config.OS, Architecture: config.Architecture, Variant: config.Variant}, platform) {
					continue
				}
			}
			return image, descriptor.Digest, nil
		}
	}
	return nil, zero, fmt.Errorf("%w: %s", ErrPlatformMissing, platform)
}

func openChildIndex(index imageIndex, digest v1.Hash) (imageIndex, error) {
	if local, ok := index.(*archiveIndex); ok {
		return local.childIndex(digest)
	}
	child, err := index.(v1.ImageIndex).ImageIndex(digest)
	if err != nil {
		return nil, classifyRegistryError(err)
	}
	actual, err := child.Digest()
	if err != nil {
		return nil, classifyRegistryError(err)
	}
	if actual != digest {
		return nil, fmt.Errorf("%w: nested image index digest mismatch", ErrDigestMismatch)
	}
	return child, nil
}

func platformMatches(actual, requested v1.Platform) bool {
	return actual.OS == requested.OS && actual.Architecture == requested.Architecture &&
		(requested.Variant == "" || actual.Variant == requested.Variant)
}

func imageConfig(image v1.Image, dockerArchive bool) (*v1.ConfigFile, *v1.Manifest, v1.Hash, error) {
	var manifest *v1.Manifest
	var err error
	var zero v1.Hash
	// A Docker save archive has no original registry manifest. Synthesizing
	// it requires reading the layers, so leave that to Image.Digest.
	if !dockerArchive {
		manifest, err = image.Manifest()
		if err != nil {
			return nil, nil, zero, classifyRegistryError(err)
		}
		if manifest.Config.Size < 0 || manifest.Config.Size > maxMetadataBytes {
			return nil, nil, zero, errors.New("image config exceeds metadata size limit")
		}
	}
	config, err := image.ConfigFile()
	if err != nil {
		return nil, nil, zero, fmt.Errorf("read image config: %w", classifyRegistryError(err))
	}
	digest, err := image.ConfigName()
	if err != nil {
		return nil, nil, zero, classifyRegistryError(err)
	}
	if manifest != nil && digest != manifest.Config.Digest {
		return nil, nil, zero, fmt.Errorf("%w: image config digest mismatch", ErrDigestMismatch)
	}
	return config, manifest, digest, nil
}

func classifyRegistryError(err error) error {
	if err == nil {
		return nil
	}
	var transportErr *transport.Error
	if !errors.As(err, &transportErr) {
		return err
	}
	switch transportErr.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("%w: %w", ErrUnauthorized, err)
	case http.StatusNotFound:
		return fmt.Errorf("%w: %w", ErrImageNotFound, err)
	case http.StatusTooManyRequests:
		return fmt.Errorf("%w: %w", ErrRateLimited, err)
	default:
		return err
	}
}
