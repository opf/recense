package oci

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func TestDockerArchiveWhiteoutsAndLinks(t *testing.T) {
	lower := testLayer(t,
		regular("bin/old", "old"), regular("bin/nested/old", "old"),
		regular("remove", "old"), regular("restore", "old"), regular("keep", "keep"),
	)
	upper := testLayer(t,
		tarEntry{header: tar.Header{Name: "bin/", Typeflag: tar.TypeDir, Mode: 0o400}},
		regular("bin/new", "new"), regular("restore", "restored"),
		// Both markers come after entries they must preserve in this layer.
		regular("bin/.wh..wh..opq", ""), regular(".wh.restore", ""), regular(".wh.remove", ""),
		tarEntry{header: tar.Header{Name: "bin/symlink", Typeflag: tar.TypeSymlink, Linkname: "/keep"}},
		tarEntry{header: tar.Header{Name: "bin/hardlink", Typeflag: tar.TypeLink, Linkname: "keep"}},
	)
	image := testImage(t, runtime.GOARCH, lower, upper)
	source := dockerArchive(t, image)
	dir := t.TempDir()
	identity, err := Extract(t.Context(), ExtractOptions{Reference: source, DestDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	config, err := image.ConfigName()
	if err != nil {
		t.Fatal(err)
	}
	if identity.RequestedReference != source || identity.Platform != "linux/"+runtime.GOARCH ||
		identity.VerifiedDigest == "" || identity.ConfigDigest != config.String() {
		t.Fatalf("unexpected identity: %+v", identity)
	}
	for name, expected := range map[string]string{
		"bin/new": "new", "restore": "restored", "keep": "keep", "bin/symlink": "keep", "bin/hardlink": "keep",
	} {
		checkFile(t, dir, name, expected)
	}
	for _, name := range []string{"bin/old", "bin/nested", "remove", ".wh.remove", ".wh.restore", "bin/.wh..wh..opq"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still exists: %v", name, err)
		}
	}
	original, err := os.Stat(filepath.Join(dir, "keep"))
	if err != nil {
		t.Fatal(err)
	}
	linked, err := os.Stat(filepath.Join(dir, "bin/hardlink"))
	if err != nil || !os.SameFile(original, linked) {
		t.Fatalf("hardlink and source differ: %v", err)
	}
}

func TestRejectUnsafeLayerEntries(t *testing.T) {
	for _, test := range []struct {
		name    string
		entries []tarEntry
		want    string
	}{
		{"traversal", []tarEntry{regular("../escaped", "bad")}, "unsafe tar path"},
		{"embedded traversal", []tarEntry{regular("dir/../escaped", "bad")}, "unsafe tar path"},
		{"absolute path", []tarEntry{regular("/escaped", "bad")}, "unsafe tar path"},
		{"non-dir root", []tarEntry{regular(".", "bad")}, "invalid root tar entry"},
		{"symlink target", []tarEntry{{header: tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "../escaped"}}}, "escapes extraction root"},
		{"symlink parent", []tarEntry{
			{header: tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "inside"}},
			regular("link/escaped", "bad"),
		}, "symlink ancestor"},
		{"hardlink traversal", []tarEntry{{header: tar.Header{Name: "link", Typeflag: tar.TypeLink, Linkname: "../escaped"}}}, "unsafe tar path"},
		{"symlink as hardlink target", []tarEntry{
			{header: tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "inside"}},
			{header: tar.Header{Name: "hardlink", Typeflag: tar.TypeLink, Linkname: "link"}},
		}, "is not a regular file"},
		{"unsupported", []tarEntry{{header: tar.Header{Name: "contiguous", Typeflag: tar.TypeCont}}}, "unsupported tar entry"},
		{"whiteout traversal", []tarEntry{regular(".wh...", "")}, "invalid OCI whiteout target"},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := dockerArchive(t, testImage(t, runtime.GOARCH, testLayer(t, test.entries...)))
			parent := t.TempDir()
			dest := filepath.Join(parent, "rootfs")
			identity, err := Extract(t.Context(), ExtractOptions{Reference: source, DestDir: dest})
			if err == nil || !strings.Contains(err.Error(), test.want) || identity != nil {
				t.Fatalf("Extract = %+v, %v, want %q", identity, err, test.want)
			}
			if _, err := os.Lstat(filepath.Join(parent, "escaped")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("extraction wrote outside root: %v", err)
			}
		})
	}
}

func TestRejectNulTarPaths(t *testing.T) {
	if _, err := archivePath("bad\x00path"); !errors.Is(err, ErrUnsafeTarPath) {
		t.Fatalf("archivePath NUL = %v, want ErrUnsafeTarPath", err)
	}
	if _, err := symlinkTarget("link", "bad\x00target"); !errors.Is(err, ErrUnsafeTarPath) {
		t.Fatalf("symlinkTarget NUL = %v, want ErrUnsafeTarPath", err)
	}
}

func TestSkipDeviceNodesAndFIFOs(t *testing.T) {
	lower := testLayer(t,
		regular("dev/null", "lower"),
		regular("run/pipe", "lower"),
		regular("shadowdir/nested", "lower"),
		regular("keep", "ok"),
	)
	upper := testLayer(t,
		tarEntry{header: tar.Header{Name: "dev/null", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3}},
		tarEntry{header: tar.Header{Name: "sys/dev/sda", Typeflag: tar.TypeBlock, Devmajor: 8, Devminor: 0}},
		tarEntry{header: tar.Header{Name: "run/pipe", Typeflag: tar.TypeFifo}},
		tarEntry{header: tar.Header{Name: "shadowdir", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 5}},
	)
	source := dockerArchive(t, testImage(t, runtime.GOARCH, lower, upper))
	dest := filepath.Join(t.TempDir(), "rootfs")
	if _, err := Extract(t.Context(), ExtractOptions{Reference: source, DestDir: dest}); err != nil {
		t.Fatal(err)
	}
	checkFile(t, dest, "keep", "ok")
	for _, absent := range []string{"dev/null", "run/pipe", "shadowdir", "sys"} {
		if _, err := os.Lstat(filepath.Join(dest, absent)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s exists after special entry: %v", absent, err)
		}
	}
	// Special entries still count against extraction file limits and reject symlink ancestors.
	_, err := Extract(t.Context(), ExtractOptions{Reference: source, DestDir: t.TempDir(), MaxFiles: 2})
	if !errors.Is(err, ErrMaxFiles) {
		t.Fatalf("Extract with tight MaxFiles = %v, want ErrMaxFiles", err)
	}
	symSource := dockerArchive(t, testImage(t, runtime.GOARCH, testLayer(t,
		tarEntry{header: tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "inside"}},
		tarEntry{header: tar.Header{Name: "link/null", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3}},
	)))
	_, err = Extract(t.Context(), ExtractOptions{Reference: symSource, DestDir: filepath.Join(t.TempDir(), "rootfs")})
	if err == nil || !strings.Contains(err.Error(), "symlink ancestor") {
		t.Fatalf("Extract special entry through symlink = %v, want symlink ancestor", err)
	}
}

func TestClassifyRegistryError(t *testing.T) {
	for _, tc := range []struct {
		code int
		want error
	}{
		{http.StatusUnauthorized, ErrUnauthorized},
		{http.StatusForbidden, ErrUnauthorized},
		{http.StatusNotFound, ErrImageNotFound},
		{http.StatusTooManyRequests, ErrRateLimited},
	} {
		err := classifyRegistryError(&transport.Error{StatusCode: tc.code})
		if !errors.Is(err, tc.want) {
			t.Errorf("classifyRegistryError(%d) = %v, want %v", tc.code, err, tc.want)
		}
	}
	raw := &transport.Error{StatusCode: http.StatusInternalServerError}
	if got := classifyRegistryError(raw); got != raw {
		t.Fatalf("classifyRegistryError(500) = %v, want raw error", got)
	}
}

func TestPosixBackslashPathsAndSymlinks(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("POSIX literal backslashes are invalid on Windows")
	}
	unit := `usr/lib/systemd/system/system-systemd\x2dcryptsetup.slice`
	source := dockerArchive(t, testImage(t, runtime.GOARCH, testLayer(t,
		regular(unit, "[Unit]\n"),
		tarEntry{header: tar.Header{Name: "etc/systemd/system/cryptsetup.slice", Typeflag: tar.TypeSymlink, Linkname: "/" + unit}},
	)))
	dest := filepath.Join(t.TempDir(), "rootfs")
	if _, err := Extract(t.Context(), ExtractOptions{Reference: source, DestDir: dest}); err != nil {
		t.Fatal(err)
	}
	checkFile(t, dest, unit, "[Unit]\n")
	checkFile(t, dest, "etc/systemd/system/cryptsetup.slice", "[Unit]\n")
}

func TestExtractionLimitsAcrossLayers(t *testing.T) {
	if DefaultMaxTotalBytes != 2500<<20 {
		t.Fatalf("default extraction byte limit = %d, want 2500 MiB", DefaultMaxTotalBytes)
	}
	image := testImage(t, runtime.GOARCH,
		testLayer(t, regular("one", "123")),
		testLayer(t, regular("two", "456")),
	)
	source := dockerArchive(t, image)
	for _, test := range []struct {
		name  string
		bytes int64
		files int
		want  string
	}{
		{"file limit", 2 * allocBlockBytes, 1, "maximum file count"},
		{"byte limit", 2*allocBlockBytes - 1, 2, "maximum extracted bytes"},
		{"exact", 2 * allocBlockBytes, 2, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			dest := t.TempDir()
			identity, err := Extract(t.Context(), ExtractOptions{
				Reference: source, DestDir: dest, MaxTotalBytes: test.bytes, MaxFiles: test.files,
			})
			if test.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				checkFile(t, dest, "two", "456")
				return
			}
			if identity != nil || err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Extract = %+v, %v, want %q", identity, err, test.want)
			}
			checkFile(t, dest, "one", "123")
			if _, err := os.Stat(filepath.Join(dest, "two")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("rejected file exists: %v", err)
			}
		})
	}
}

func TestExtractionManySmallFilesBlockBudget(t *testing.T) {
	// 20 files of 4,097 bytes have 81,940 logical bytes, but allocate 20 * 8,192 = 163,840 bytes on 4 KiB blocks.
	payload := strings.Repeat("a", int(allocBlockBytes)+1)
	entries := make([]tarEntry, 0, 20)
	for i := range 20 {
		entries = append(entries, regular(fmt.Sprintf("f-%02d", i), payload))
	}
	image := testImage(t, runtime.GOARCH, testLayer(t, entries...))
	source := dockerArchive(t, image)
	if _, err := Extract(t.Context(), ExtractOptions{
		Reference: source, DestDir: t.TempDir(), MaxTotalBytes: 120_000, MaxFiles: 100,
	}); err == nil || !strings.Contains(err.Error(), "maximum extracted bytes") {
		t.Fatalf("expected block-allocation limit failure, got %v", err)
	}
	if _, err := Extract(t.Context(), ExtractOptions{
		Reference: source, DestDir: t.TempDir(), MaxTotalBytes: 20 * 2 * allocBlockBytes, MaxFiles: 100,
	}); err != nil {
		t.Fatalf("expected extraction within exact block budget to succeed, got %v", err)
	}

	// Implicit parent directories must also be charged against MaxTotalBytes.
	nested := dockerArchive(t, testImage(t, runtime.GOARCH, testLayer(t, regular("one/two/file", "ok"))))
	if _, err := Extract(t.Context(), ExtractOptions{
		Reference: nested, DestDir: t.TempDir(), MaxTotalBytes: 2 * allocBlockBytes, MaxFiles: 10,
	}); err == nil || !strings.Contains(err.Error(), "maximum extracted bytes") {
		t.Fatalf("expected implicit directories to enforce byte budget, got %v", err)
	}
	if _, err := Extract(t.Context(), ExtractOptions{
		Reference: nested, DestDir: t.TempDir(), MaxTotalBytes: 3 * allocBlockBytes, MaxFiles: 10,
	}); err != nil {
		t.Fatalf("expected nested file within 3-block budget to succeed, got %v", err)
	}
}

func TestOCILayoutArchive(t *testing.T) {
	image := testImage(t, "amd64", testLayer(t, regular("local", "OCI archive")))
	dir := t.TempDir()
	path, err := layout.Write(dir, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	// Some single-image OCI archives omit platform on the index descriptor.
	if err := path.AppendImage(image); err != nil {
		t.Fatal(err)
	}
	filename := writeLayoutTar(t, dir)
	destination := t.TempDir()
	identity, err := Extract(t.Context(), ExtractOptions{
		Reference: "oci-archive:" + filename, Platform: "linux/amd64", DestDir: destination,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkFile(t, destination, "local", "OCI archive")
	if identity.VerifiedDigest != imageDigest(t, image).String() {
		t.Fatalf("unverified local OCI digest: %+v", identity)
	}

	layers, err := image.Layers()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := layers[0].Digest()
	if err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(dir, blobPath(digest))
	data, err := os.ReadFile(blob)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 1
	if err := os.WriteFile(blob, data, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Extract(t.Context(), ExtractOptions{
		Reference: "oci-archive:" + writeLayoutTar(t, dir), Platform: "linux/amd64", DestDir: t.TempDir(),
	})
	if err == nil || !strings.Contains(err.Error(), "blob size or digest mismatch") {
		t.Fatalf("corrupted OCI blob error = %v", err)
	}
}

func TestPullVerifiedPlatformManifest(t *testing.T) {
	amd := testImage(t, "amd64", testLayer(t, regular("arch", "amd64")))
	arm := testImage(t, "arm64", testLayer(t, regular("arch", "arm64")))
	index := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
	)
	rootDigest, err := index.Digest()
	if err != nil {
		t.Fatal(err)
	}
	armDigest := imageDigest(t, arm)
	amdRaw, err := amd.RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	var tamper atomic.Value
	tamper.Store("")
	var requests atomic.Int64
	handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if digest := tamper.Load().(string); digest != "" && strings.HasSuffix(r.URL.Path, "/manifests/"+digest) {
			w.Header().Set("Content-Type", string(types.DockerManifestSchema2))
			w.Header().Set("Docker-Content-Digest", digest)
			w.Write(amdRaw)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")
	tag, err := name.NewTag(host + "/example:fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(tag, index, remote.WithContext(t.Context())); err != nil {
		t.Fatal(err)
	}
	before := requests.Load()
	if _, err := Extract(t.Context(), ExtractOptions{Reference: tag.Name(), DestDir: t.TempDir()}); err == nil || requests.Load() != before {
		t.Fatalf("unpinned reference should fail without a registry request: %v", err)
	}

	reference := tag.Name() + "@" + rootDigest.String()
	config, err := arm.ConfigName()
	if err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	identity, err := Extract(t.Context(), ExtractOptions{Reference: reference, Platform: "linux/arm64", DestDir: dest})
	if err != nil {
		t.Fatal(err)
	}
	if identity.VerifiedDigest != armDigest.String() || identity.ConfigDigest != config.String() ||
		identity.Platform != "linux/arm64" || identity.RequestedReference != reference {
		t.Fatalf("wrong platform manifest identity: %+v", identity)
	}
	checkFile(t, dest, "arch", "arm64")

	_, err = Extract(t.Context(), ExtractOptions{Reference: reference, Platform: "linux/s390x", DestDir: t.TempDir()})
	if !errors.Is(err, ErrPlatformMissing) {
		t.Fatalf("missing platform error = %v", err)
	}

	for _, digest := range []v1.Hash{rootDigest, armDigest} {
		tamper.Store(digest.String())
		_, err := Extract(t.Context(), ExtractOptions{Reference: reference, Platform: "linux/arm64", DestDir: t.TempDir()})
		if err == nil || !strings.Contains(err.Error(), "digest") {
			t.Errorf("registry digest substitution for %s returned %v", digest, err)
		}
	}
}

type tarEntry struct {
	header tar.Header
	body   string
}

func regular(name, data string) tarEntry {
	return tarEntry{header: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))}, body: data}
}

func testLayer(t *testing.T, entries ...tarEntry) v1.Layer {
	t.Helper()
	var contents bytes.Buffer
	writer := tar.NewWriter(&contents)
	for _, entry := range entries {
		if err := writer.WriteHeader(&entry.header); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(writer, entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	layer, err := tarball.LayerFromReader(&contents)
	if err != nil {
		t.Fatal(err)
	}
	return layer
}

func testImage(t *testing.T, arch string, layers ...v1.Layer) v1.Image {
	t.Helper()
	image, err := mutate.AppendLayers(empty.Image, layers...)
	if err != nil {
		t.Fatal(err)
	}
	config, err := image.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	config.OS, config.Architecture = "linux", arch
	image, err = mutate.ConfigFile(image, config)
	if err != nil {
		t.Fatal(err)
	}
	return image
}

func dockerArchive(t *testing.T, image v1.Image) string {
	t.Helper()
	filename := filepath.Join(t.TempDir(), "docker.tar")
	tag, err := name.NewTag("test:fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := tarball.WriteToFile(filename, tag, image); err != nil {
		t.Fatal(err)
	}
	return "docker-archive:" + filename
}

func writeLayoutTar(t *testing.T, dir string) string {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "oci.tar"))
	if err != nil {
		t.Fatal(err)
	}
	archive := tar.NewWriter(file)
	err = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		name, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		header := tar.Header{Name: filepath.ToSlash(name), Mode: 0o644, Size: int64(len(data))}
		if err := archive.WriteHeader(&header); err != nil {
			return err
		}
		_, err = archive.Write(data)
		return err
	})
	if err := errors.Join(err, archive.Close(), file.Close()); err != nil {
		t.Fatal(err)
	}
	return file.Name()
}

func imageDigest(t *testing.T, img v1.Image) v1.Hash {
	t.Helper()
	digest, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func checkFile(t *testing.T, dir, name, expected string) {
	t.Helper()
	actual, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || string(actual) != expected {
		t.Errorf("%s = %q, %v, want %q", name, actual, err, expected)
	}
}
