package catalog

import (
	"archive/zip"
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/syftjson"
	"github.com/anchore/syft/syft/format/syftjson/model"
	syftPkg "github.com/anchore/syft/syft/pkg"
	"github.com/gabriel-vasile/mimetype"
	"github.com/opf/recense/internal/protocol"
)

func TestResolverPaths(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "im[age")
	putFile(t, root, "usr/lib/state.db", []byte("state"))
	putFile(t, root, "usr/lib/with\nnewline.db", []byte("another"))
	putFile(t, base, "image-neighbor/state.db", []byte("outside"))
	link(t, "im[age", filepath.Join(base, "root-alias"))

	tests := []struct {
		name, base, absolute, want string
	}{
		{"default base", "", "/usr/lib/state.db", "/usr/lib/state.db"},
		{"parent base", base, "/im[age/usr/lib/state.db", "/im[age/usr/lib/state.db"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := testResolver(t, Options{Root: filepath.Join(base, "root-alias"), BasePath: tt.base})
			wantRoot, err := canonicalPath(root)
			if err != nil {
				t.Fatal(err)
			}
			if r.root != wantRoot {
				t.Fatalf("root = %q, want %q", r.root, wantRoot)
			}
			for _, name := range []string{"usr/lib/state.db", "./usr//lib/../lib/state.db", tt.absolute} {
				got := byPaths(t, r, name)
				if len(got) != 1 || got[0].RealPath != tt.want || got[0].AccessPath != tt.want {
					t.Fatalf("FilesByPath(%q) = %v, want %q", name, got, tt.want)
				}
			}
			if got := byPaths(t, r, "../image-neighbor/state.db"); len(got) != 0 {
				t.Fatalf("sibling path resolved: %v", got)
			}
			if got := r.RelativeFileByPath(file.Location{}, tt.absolute); got == nil || got.RealPath != tt.want {
				t.Fatalf("RelativeFileByPath = %v, want %q", got, tt.want)
			}
			for _, pattern := range []string{"usr/lib/*.db", "**/*.db", "/usr/lib/*.db"} {
				got, err := r.FilesByGlob(pattern)
				if err != nil || len(got) != 2 || !strings.Contains(got[1].RealPath, "\n") {
					t.Fatalf("FilesByGlob(%q) = %v, %v", pattern, got, err)
				}
			}
		})
	}
}

func TestResolverBackslashPaths(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("POSIX literal backslashes are invalid on Windows")
	}
	root := t.TempDir()
	unit := `usr/lib/systemd/system/system-systemd\x2dcryptsetup.slice`
	putFile(t, root, unit, []byte("[Unit]\n"))
	if err := os.MkdirAll(filepath.Join(root, "etc/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	link(t, "/"+unit, filepath.Join(root, "etc/systemd/system/cryptsetup.slice"))

	r := testResolver(t, Options{Root: root})
	got := byPaths(t, r, "/"+unit, "/etc/systemd/system/cryptsetup.slice")
	if len(got) != 2 || got[0].RealPath != "/"+unit || got[1].RealPath != "/"+unit || got[1].AccessPath != "/etc/systemd/system/cryptsetup.slice" {
		t.Fatalf("FilesByPath = %v, want /%s", got, unit)
	}
	for _, pattern := range []string{"**/systemd/system/*.slice", "/usr/lib/systemd/system/*.slice"} {
		hits, err := r.FilesByGlob(pattern)
		if err != nil {
			t.Fatalf("FilesByGlob(%q): %v", pattern, err)
		}
		if len(hits) != 1 || hits[0].RealPath != "/"+unit {
			t.Fatalf("FilesByGlob(%q) = %v, want /%s", pattern, hits, unit)
		}
	}
}

func TestResolverSymlinkContainment(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	putFile(t, root, "data/value", []byte("inside"))
	putFile(t, parent, "outside/value", []byte("outside"))
	link(t, "data/value", filepath.Join(root, "relative"))
	link(t, "/data/value", filepath.Join(root, "absolute"))
	link(t, "/data", filepath.Join(root, "alias"))
	link(t, "alias", filepath.Join(root, "second-alias"))
	link(t, "../outside", filepath.Join(root, "escape"))
	link(t, filepath.Join(parent, "outside"), filepath.Join(root, "absolute-escape"))
	link(t, "cycle-b", filepath.Join(root, "cycle-a"))
	link(t, "cycle-a", filepath.Join(root, "cycle-b"))

	r := testResolver(t, Options{Root: root})
	for _, name := range []string{"relative", "absolute", "alias/value", "second-alias/value"} {
		got := byPaths(t, r, name)
		if len(got) != 1 || got[0].RealPath != "/data/value" || got[0].AccessPath != "/"+name {
			t.Fatalf("FilesByPath(%q) = %v", name, got)
		}
		reader, err := r.FileContentsByLocation(got[0])
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(reader)
		if err := errors.Join(err, reader.Close()); err != nil || string(data) != "inside" {
			t.Fatalf("read %q: %q, %v", name, data, err)
		}
	}
	for _, name := range []string{"../outside/value", "escape/value", "absolute-escape/value", "cycle-a"} {
		if got := byPaths(t, r, name); len(got) != 0 {
			t.Fatalf("unsafe path %q resolved to %v", name, got)
		}
	}
	for _, pattern := range []string{"escape/*", "**/escape/*", "absolute-escape/*"} {
		if got, err := r.FilesByGlob(pattern); err != nil || len(got) != 0 {
			t.Fatalf("unsafe glob %q returned %v, %v", pattern, got, err)
		}
	}
	for _, pattern := range []string{"alias/*", "**/second-alias/*"} {
		if got, err := r.FilesByGlob(pattern); err != nil || len(got) != 1 || got[0].RealPath != "/data/value" {
			t.Fatalf("contained glob %q returned %v, %v", pattern, got, err)
		}
	}

	for loc := range r.AllLocations(context.Background()) {
		if loc.AccessPath == "/escape" {
			if f, err := r.FileContentsByLocation(loc); err == nil {
				f.Close()
				t.Fatal("read contents of an escaping symlink")
			}
		}
	}
}

func TestResolverUnmergedUsr(t *testing.T) {
	const module = "/lib/modules/6.8.0-1/dummy.ko"
	root := t.TempDir()
	putFile(t, root, "usr"+module, []byte("usr module"))
	putFile(t, root, module, []byte("root module"))
	r := testResolver(t, Options{Root: root})
	checkModuleLocation(t, byPaths(t, r, module), module, module)
	hits, err := r.FilesByGlob("/lib/**/*.ko")
	if err != nil {
		t.Fatal(err)
	}
	checkModuleLocation(t, hits, module, module)
}

func checkModuleLocation(t *testing.T, got []file.Location, accessPath, realPath string) {
	t.Helper()
	if len(got) != 1 || got[0].AccessPath != accessPath || got[0].RealPath != realPath {
		t.Fatalf("got locations %v, want access %q and real %q", got, accessPath, realPath)
	}
}

func TestResolverExclusions(t *testing.T) {
	root := t.TempDir()
	insideTemp := filepath.Join(root, "temporary")
	if err := os.Mkdir(insideTemp, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"hidden/one", "hidden-extra/two", "trees/deep/file",
		"literal*[?]/one", "literal-match/one", "visible/one", "visible/two", "skip/one",
		"raw/**/one", "raw/other/two",
	} {
		putFile(t, root, path, []byte("BZh"))
	}
	link(t, "hidden", filepath.Join(root, "linked-hidden"))
	link(t, "visible", filepath.Join(root, "alias"))
	link(t, "alias", filepath.Join(root, "second-alias"))
	link(t, "skip/one", filepath.Join(root, "linked-file"))
	r := testResolver(t, Options{
		Root: root, TempDir: insideTemp,
		Excludes: []string{"/hidden", "./trees/**", "./literal*[?]", "./alias/one", "./skip", "raw/**"},
	})
	for _, name := range []string{
		"hidden", "hidden/one", "linked-hidden/one", "trees/deep/file", "literal*[?]/one",
		"alias/one", "second-alias/one", "skip/one", "linked-file", "raw/**/one",
	} {
		if got := byPaths(t, r, name); len(got) != 0 {
			t.Errorf("excluded path %q returned %v", name, got)
		}
	}
	for _, name := range []string{"hidden-extra/two", "literal-match/one", "alias/two", "visible/one", "raw/other/two", "trees"} {
		if !r.HasPath(name) {
			t.Errorf("included path %q not found", name)
		}
	}
	for _, alias := range []string{"alias", "second-alias"} {
		for _, pattern := range []string{alias + "/*", "**/" + alias + "/*"} {
			got, err := r.FilesByGlob(pattern)
			if err != nil || len(got) != 1 || got[0].AccessPath != "/"+alias+"/two" {
				t.Errorf("FilesByGlob(%q) = %v, %v", pattern, got, err)
			}
		}
	}
	got, err := r.FilesByMIMEType("application/x-bzip2")
	if err != nil || len(got) != 5 {
		t.Fatalf("MIME results = %v, %v", got, err)
	}
	for loc := range r.AllLocations(context.Background()) {
		if strings.HasPrefix(loc.RealPath, "/temporary/") || strings.HasPrefix(loc.RealPath, "/hidden/") {
			t.Errorf("unexpected indexed path %q", loc.RealPath)
		}
	}
}

func TestIndexedMIMEParity(t *testing.T) {
	const (
		elf        = "application/x-elf"
		executable = "application/x-executable"
		shared     = "application/x-sharedlib"
		macho      = "application/x-mach-binary"
		pe         = "application/vnd.microsoft.portable-executable"
		zipMIME    = "application/zip"
		apk        = "application/vnd.android.package-archive"
		jar        = "application/java-archive"
		tar        = "application/x-tar"
		cpio       = "application/x-cpio"
		zstd       = "application/zstd"
	)
	lateAPK := zipData(t, zipEntry{"padding.bin", strings.Repeat("x", 3450)}, zipEntry{"AndroidManifest.xml", ""})
	if got := mimetype.Detect(lateAPK[:3072]).String(); got != zipMIME {
		t.Fatalf("short APK detection = %q", got)
	}
	// The PDF and MARC signatures occur past the initial prefilter read.
	latePDF := append([]byte("MZ"+strings.Repeat("x", 900)), []byte("%PDF-1.0")...)
	lateMarc := []byte("070701" + strings.Repeat(" ", 14) + "4500" + strings.Repeat(" ", 1450) + "\x1e")
	legacyTar := bytes.Repeat([]byte{'a'}, 512)
	stampTarChecksum(legacyTar)
	ustar := make([]byte, 512)
	copy(ustar[257:], "ustar\x0000")
	stampTarChecksum(ustar)

	tests := []struct {
		name, mime string
		data       []byte
	}{
		{"empty", "text/plain", nil},
		{"ELF", elf, []byte("\x7fELF")},
		{"ELF executable", executable, elfHeader(2, 0)},
		{"ELF shared library", shared, elfHeader(0, 3)},
		{"Mach-O 32", macho, []byte("\xfe\xed\xfa\xce")},
		{"Mach-O 32 LE", macho, []byte("\xce\xfa\xed\xfe")},
		{"Mach-O 64", macho, []byte("\xfe\xed\xfa\xcf")},
		{"Mach-O 64 LE", macho, []byte("\xcf\xfa\xed\xfe")},
		{"Mach-O fat", macho, []byte("\xca\xfe\xba\xbe\x00\x00\x00\x02")},
		{"PE", pe, []byte("MZ")},
		{"ar", "application/x-archive", []byte("!<arch>\n")},
		{"cpio odc", cpio, []byte("070707")},
		{"cpio newc", cpio, []byte("070701")},
		{"cpio crc", cpio, []byte("070702")},
		{"cpio binary", cpio, []byte("\xc7\x71\x00\x00\x00\x00")},
		{"legacy tar", tar, legacyTar},
		{"ustar", tar, ustar},
		{"bzip2", "application/x-bzip2", []byte("BZh")},
		{"gzip", "application/gzip", []byte("\x1f\x8b")},
		{"zstd", zstd, []byte("\x28\xb5\x2f\xfd")},
		{"zstd legacy", zstd, []byte("\x22\xb5\x2f\xfd")},
		{"zstd skippable", zstd, []byte("\x5f\x2a\x4d\x18")},
		{"xz", "application/x-xz", []byte("\xfd\x37\x7a\x58\x5a\x00")},
		{"7z", "application/x-7z-compressed", []byte("7z\xbc\xaf\x27\x1c")},
		{"APK with late manifest", apk, lateAPK},
		{"cab", "application/vnd.ms-cab-compressed", []byte("MSCF\x00\x00\x00\x00")},
		{"jar", jar, zipData(t, zipEntry{"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n"})},
		{"xar", "application/x-xar", []byte("xar!")},
		{"zip", zipMIME, zipData(t, zipEntry{"test.txt", "hello"})},
		{"empty zip", zipMIME, []byte("PK\x05\x06")},
		{"deb", "application/vnd.debian.binary-package", []byte("!<arch>\ndebian-binary")},
		{"rar", "application/vnd.rar", []byte("Rar!\x1a\x07\x00")},
		{"lzip", "application/lzip", []byte("LZIP")},
		{"late PDF", "application/pdf", latePDF},
		{"late MARC", "application/marc", lateMarc},
	}

	if len(mimeCodes) != 45 {
		t.Fatalf("indexed MIME strings = %d, want 45", len(mimeCodes))
	}
	root := t.TempDir()
	expectedPaths := make(map[string][]string)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			baseline, _, _ := strings.Cut(mimetype.Detect(tt.data).String(), ";")
			if baseline != tt.mime {
				t.Fatalf("fixture MIME = %q, want %q", baseline, tt.mime)
			}
			putFile(t, root, tt.name, tt.data)
			if mimeCodes[baseline] != 0 {
				expectedPaths[baseline] = append(expectedPaths[baseline], "/"+tt.name)
			}
		})
	}
	r := testResolver(t, Options{Root: root})
	for _, mime := range indexedMIMETypes {
		t.Run(mime, func(t *testing.T) {
			lookup := mimetype.Lookup(mime)
			want := expectedPaths[mime]
			if lookup != nil && lookup.String() == mime && len(want) == 0 {
				t.Fatalf("missing fixture for canonical MIME %q", mime)
			}
			slices.Sort(want)
			hits, err := r.FilesByMIMEType(mime)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, hit := range hits {
				got = append(got, hit.RealPath)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("indexed paths = %q, want %q", got, want)
			}
		})
	}

	t.Run("plain files stop at 512 bytes", func(t *testing.T) {
		putFile(t, root, "plain", []byte(strings.Repeat("package example\n", 512)))
		f, err := r.openRegular("plain")
		if err != nil {
			t.Fatal(err)
		}
		defer closeReadOnce(f)
		var buffer [mimeReadLimit]byte
		if got := detectIndexedMIME(f, &buffer); got != "" {
			t.Fatalf("text file reached MIME detection: %q", got)
		}
		if pos, err := f.Seek(0, io.SeekCurrent); err != nil || pos != 512 {
			t.Fatalf("read %d bytes, want 512: %v", pos, err)
		}
		if got := testing.AllocsPerRun(100, func() {
			if indexedMIMEReadLimit(buffer[:mimeHeaderSize]) != 0 {
				panic("text header passed the prefilter")
			}
		}); got != 0 {
			t.Fatalf("MIME prefilter allocated %v times per header", got)
		}
	})
}

func TestStreamSBOMPackages(t *testing.T) {
	dir := t.TempDir()
	data := `{"descriptor":{"ignored":[{},[],1e9999]},"artifacts":[
		{"id":"id-a","name":"alpha","version":"1.0","type":"deb","purl":"pkg:deb/alpha@1.0",
		 "locations":[{"path":"/a"},{"path":"/b"}],"metadata":{"ignored":true}},
		{"id":"id-b","name":"beta","version":"2.0","type":"npm","locations":[]}
	],"artifactRelationships":[{"parent":"id-a","child":"id-b","type":"depends-on"}],"schema":{}}`
	sbomPath := putFile(t, dir, "valid.json", []byte(data))
	var got []protocol.PackageRecord
	count, err := StreamSBOMPackages(sbomPath, func(record protocol.PackageRecord) error {
		got = append(got, record)
		return nil
	})
	want := []protocol.PackageRecord{
		{ID: "id-a", Name: "alpha", Version: "1.0", Type: "deb", PURL: "pkg:deb/alpha@1.0", Paths: []string{"/a", "/b"}},
		{ID: "id-b", Name: "beta", Version: "2.0", Type: "npm", Paths: []string{}},
	}
	if err != nil || count != len(want) || !reflect.DeepEqual(got, want) {
		t.Fatalf("streamed %d records: %#v, %v", count, got, err)
	}

	stop := errors.New("stop emitting")
	count, err = StreamSBOMPackages(sbomPath, func(record protocol.PackageRecord) error {
		if record.ID == "id-b" {
			return stop
		}
		return nil
	})
	if count != 1 || !errors.Is(err, stop) {
		t.Fatalf("callback failure returned count %d, %v", count, err)
	}
}

func TestStreamSBOMPackagesInvalid(t *testing.T) {
	for _, tt := range []struct {
		name, json string
		count      int
		invalid    bool
	}{
		{"empty array", `{"artifacts":[]}`, 0, false},
		{"missing artifacts", `{"schema":{}}`, 0, true},
		{"null artifacts", `{"artifacts":null}`, 0, true},
		{"non-object root", `[]`, 0, true},
		{"non-object package", `{"artifacts":[null]}`, 0, true},
		{"invalid package field", `{"artifacts":[{},{"name":42}]}`, 1, true},
		{"truncated array", `{"artifacts":[{}`, 1, true},
		{"truncated following field", `{"artifacts":[{}],"files":[`, 1, true},
		{"trailing data", `{"artifacts":[{}]} null`, 1, true},
		{"duplicate artifacts", `{"artifacts":[{}],"artifacts":[]}`, 1, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := putFile(t, t.TempDir(), "sbom", []byte(tt.json))
			count, err := StreamSBOMPackages(p, func(protocol.PackageRecord) error { return nil })
			if count != tt.count || (err != nil) != tt.invalid {
				t.Fatalf("stream returned count %d, err %v", count, err)
			}
		})
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := StreamSBOMPackages(missing, func(protocol.PackageRecord) error { return nil }); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing SBOM: %v", err)
	}
}

func TestCatalogDirectory(t *testing.T) {
	root, temp := t.TempDir(), t.TempDir()
	putFile(t, root, "var/lib/dpkg/status", []byte("Package: catalog-test\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.2.3\nDescription: fixture\n\n"))
	out := filepath.Join(t.TempDir(), "sbom.json")
	stats, err := CatalogDirectory(context.Background(), Options{Root: root, TempDir: temp, OutputSBOMPath: out})
	if err != nil || stats.PackageCount != 1 {
		t.Fatalf("CatalogDirectory = %+v, %v", stats, err)
	}
	var records []protocol.PackageRecord
	count, err := StreamSBOMPackages(out, func(record protocol.PackageRecord) error {
		records = append(records, record)
		return nil
	})
	if err != nil || count != 1 || records[0].Name != "catalog-test" || records[0].Version != "1.2.3" ||
		!slices.Contains(records[0].Paths, "/var/lib/dpkg/status") {
		t.Fatalf("streamed %d packages: %+v, %v", count, records, err)
	}

	sbom, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer sbom.Close()
	decoded, _, _, err := syftjson.NewFormatDecoder().Decode(sbom)
	if err != nil || decoded == nil || decoded.Artifacts.Packages.PackageCount() != 1 || decoded.Descriptor.Version != protocol.SyftVersion {
		t.Fatalf("Syft failed to decode matching SBOM: %v", err)
	}
	entries, err := os.ReadDir(temp)
	if err != nil || len(entries) != 0 {
		t.Fatalf("catalog indexes left behind: %v, %v", entries, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelledPath := filepath.Join(t.TempDir(), "cancelled.json")
	_, err = CatalogDirectory(ctx, Options{Root: root, OutputSBOMPath: cancelledPath})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled catalog returned %v", err)
	}
	if _, err := os.Stat(cancelledPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("cancelled scan published output: %v", err)
	}
}

func TestCompactEvidence(t *testing.T) {
	supporting := model.Relationship{Parent: "pkg", Child: "file", Type: "evident-by", Metadata: map[string]string{"kind": "supporting"}}
	primary := supporting
	primary.Metadata = map[string]string{"kind": "primary"}
	contains := model.Relationship{Parent: "pkg", Child: "other", Type: "contains"}
	input := []model.Relationship{supporting, primary, supporting, primary, contains, contains}
	want := []model.Relationship{supporting, primary, contains, contains}
	if got := compactEvidence(input); !reflect.DeepEqual(got, want) {
		t.Fatalf("compactEvidence = %+v, want %+v", got, want)
	}
}

func TestIsKernelModulePath(t *testing.T) {
	for _, wantTrue := range []string{
		"usr/lib/modules/6.8.0/kernel/fs/ext4/ext4.ko",
		"lib/modules/6.8.0/kernel/drivers/net/tun.ko.zst",
		"/usr/lib/modules/6.8.0/extra/custom.ko.gz",
		"/lib/modules/6.8.0/kernel/net/wireguard.ko.xz",
	} {
		if !isKernelModulePath(wantTrue) {
			t.Errorf("isKernelModulePath(%q) = false, want true", wantTrue)
		}
	}
	for _, wantFalse := range []string{
		"usr/lib/modules/6.8.0/modules.dep",
		"usr/bin/foo.ko",
		"etc/os-release",
	} {
		if isKernelModulePath(wantFalse) {
			t.Errorf("isKernelModulePath(%q) = true, want false", wantFalse)
		}
	}
}

func TestCatalogDirectorySplitKernelModules(t *testing.T) {
	root, temp := t.TempDir(), t.TempDir()
	const moduleDir = "/lib/modules/6.8.0-1/kernel/drivers/"
	directModule, aliasModule := moduleDir+"dummy.ko", moduleDir+"alias-only.ko"
	const dpkgStatus = "Package: %s\nStatus: install ok installed\nArchitecture: amd64\nVersion: 6.8.0-1\nDescription: fixture\n\n"
	putFile(t, root, "var/lib/dpkg/status", []byte(fmt.Sprintf(dpkgStatus, "direct-owner")+fmt.Sprintf(dpkgStatus, "alias-owner")))
	const digest = "00000000000000000000000000000000  "
	putFile(t, root, "var/lib/dpkg/info/direct-owner.md5sums", []byte(digest+"usr"+directModule+"\n"))
	putFile(t, root, "var/lib/dpkg/info/alias-owner.md5sums", []byte(digest+directModule[1:]+"\n"+digest+aliasModule[1:]+"\n"+digest+"opt/module-alias\n"))
	putFile(t, root, "usr"+directModule, minimalKernelModule(t, "dummy"))
	putFile(t, root, "usr"+aliasModule, minimalKernelModule(t, "alias_only"))
	if err := os.Mkdir(filepath.Join(root, "opt"), 0o700); err != nil {
		t.Fatal(err)
	}
	link(t, aliasModule, filepath.Join(root, "opt/module-alias"))

	r := testResolver(t, Options{Root: root})
	checkModuleLocation(t, byPaths(t, r, aliasModule), aliasModule, "/usr"+aliasModule)
	for _, pattern := range []string{"/lib/**/*.ko", moduleDir + "*.ko"} {
		hits, err := r.FilesByGlob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		if len(hits) != 2 {
			t.Fatalf("FilesByGlob(%q) = %v, want two modules", pattern, hits)
		}
		checkModuleLocation(t, hits[:1], aliasModule, "/usr"+aliasModule)
		checkModuleLocation(t, hits[1:], directModule, "/usr"+directModule)
	}
	info, err := r.lstat("lib")
	if err != nil || info.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("lstat lib = %v, %v, want symlink", info, err)
	}

	out := filepath.Join(t.TempDir(), "sbom.json")
	stats, err := CatalogDirectory(context.Background(), Options{Root: root, TempDir: temp, OutputSBOMPath: out})
	if err != nil || stats.PackageCount != 4 {
		t.Fatalf("CatalogDirectory = %+v, %v", stats, err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	decoded, _, _, err := syftjson.NewFormatDecoder().Decode(bytes.NewReader(data))
	if err != nil || decoded == nil || decoded.Artifacts.Packages.PackageCount() != stats.PackageCount {
		t.Fatalf("decode split-pass SBOM failed: count=%v err=%v", stats.PackageCount, err)
	}
	ids := make(map[string]string)
	for _, p := range decoded.Artifacts.Packages.Sorted() {
		ids[p.Name] = string(p.ID())
		if p.Name == "dummy" || p.Name == "alias_only" {
			metadata, ok := p.Metadata.(syftPkg.LinuxKernelModule)
			if p.Type != syftPkg.LinuxKernelModulePkg || !ok || metadata.KernelVersion != "6.8.0-1" {
				t.Fatalf("invalid kernel module package: %+v", p)
			}
		}
	}
	var document model.Document
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	type overlap struct{ parent, child string }
	want := map[overlap]string{
		{ids["direct-owner"], ids["dummy"]}:     "/usr" + directModule,
		{ids["alias-owner"], ids["alias_only"]}: "/usr" + aliasModule,
	}
	for _, rel := range document.ArtifactRelationships {
		if rel.Type != string(artifact.OwnershipByFileOverlapRelationship) {
			continue
		}
		pair := overlap{rel.Parent, rel.Child}
		name, ok := want[pair]
		if !ok || !reflect.DeepEqual(rel.Metadata, map[string]any{"files": []any{name}}) {
			t.Fatalf("unexpected ownership overlap: %+v", rel)
		}
		delete(want, pair)
	}
	if len(want) != 0 {
		t.Errorf("missing ownership overlaps: %v", want)
	}

	t.Run("archived owner", func(t *testing.T) {
		for _, coordinates := range []file.Coordinates{
			{RealPath: "/backup.tar", FullPath: "/backup.tar!/var/lib/dpkg/status"},
			{RealPath: "/var/lib/dpkg/status", FileSystemID: "archive-filesystem"},
		} {
			archived := syftPkg.Package{
				Name:      "archived-owner",
				Type:      syftPkg.DebPkg,
				Locations: file.NewLocationSet(file.NewLocationFromCoordinates(coordinates)),
				Metadata:  syftPkg.DpkgDBEntry{Files: []syftPkg.DpkgFileRecord{{Path: "/usr" + aliasModule}}},
			}
			archived.SetID()
			got, err := collectModuleOwners(r, syftPkg.NewCollection(archived))
			if err != nil || len(got) != 0 {
				t.Fatalf("ownership from %v = %v, %v", coordinates, got, err)
			}
		}
	})

	entries, err := os.ReadDir(temp)
	if err != nil || len(entries) != 0 {
		t.Fatalf("temp catalog indexes left behind: %v, %v", entries, err)
	}
}

func TestAppendModuleOverlapRelationships(t *testing.T) {
	const a, z = "/lib/modules/a.ko", "/lib/modules/z.ko"
	const owner = artifact.ID("owner")
	module := syftPkg.Package{
		Name:      "dummy",
		Type:      syftPkg.LinuxKernelModulePkg,
		Locations: file.NewLocationSet(file.NewLocation(z), file.NewLocation(a)),
	}
	module.SetID()
	var got []model.Relationship
	appendModuleOverlapRelationships(module, map[string][]artifact.ID{
		z: {owner, owner},
		a: {owner},
	}, &got)
	want := []model.Relationship{{
		Parent:   string(owner),
		Child:    string(module.ID()),
		Type:     string(artifact.OwnershipByFileOverlapRelationship),
		Metadata: ownershipByFilesMetadata{Files: []string{a, z}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ownership overlaps = %+v, want %+v", got, want)
	}
}

// minimalKernelModule builds a relocatable ELF64 object with a .modinfo section.
func minimalKernelModule(t *testing.T, name string) []byte {
	t.Helper()
	const headerSize, sectionSize = 64, 64
	const sectionNames = "\x00.modinfo\x00.shstrtab\x00"
	modinfo := "name=" + name + "\x00vermagic=6.8.0-1 SMP\x00license=GPL\x00\x00"
	namesOffset := headerSize + len(modinfo)
	sectionsOffset := (namesOffset + len(sectionNames) + 7) &^ 7
	header := elf.Header64{
		Ident:     [16]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)},
		Type:      uint16(elf.ET_REL),
		Machine:   uint16(elf.EM_X86_64),
		Version:   uint32(elf.EV_CURRENT),
		Shoff:     uint64(sectionsOffset),
		Ehsize:    headerSize,
		Shentsize: sectionSize,
		Shnum:     3,
		Shstrndx:  2,
	}
	sections := []elf.Section64{
		{},
		{Name: 1, Type: uint32(elf.SHT_PROGBITS), Off: headerSize, Size: uint64(len(modinfo)), Addralign: 1},
		{Name: uint32(len("\x00.modinfo\x00")), Type: uint32(elf.SHT_STRTAB), Off: uint64(namesOffset), Size: uint64(len(sectionNames)), Addralign: 1},
	}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, header); err != nil {
		t.Fatal(err)
	}
	buf.WriteString(modinfo)
	buf.WriteString(sectionNames)
	buf.Write(make([]byte, sectionsOffset-buf.Len()))
	if err := binary.Write(&buf, binary.LittleEndian, sections); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func putFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func link(t *testing.T, target, name string) {
	t.Helper()
	if err := os.Symlink(target, name); err != nil {
		t.Fatal(err)
	}
}

func testResolver(t *testing.T, opts Options) *diskResolver {
	t.Helper()
	src, err := newDiskSource(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := src.Close(); err != nil {
			t.Error(err)
		}
	})
	return src.diskResolver
}

func byPaths(t *testing.T, r *diskResolver, paths ...string) []file.Location {
	t.Helper()
	got, err := r.FilesByPath(paths...)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

type zipEntry struct {
	name string
	body string
}

func zipData(t *testing.T, entries ...zipEntry) []byte {
	t.Helper()
	var data bytes.Buffer
	w := zip.NewWriter(&data)
	for _, entry := range entries {
		f, err := w.CreateHeader(&zip.FileHeader{Name: entry.name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func elfHeader(low, high byte) []byte {
	return []byte{'\x7f', 'E', 'L', 'F', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, low, high}
}

func stampTarChecksum(header []byte) {
	copy(header[148:156], "        ")
	checksum := 0
	for _, b := range header {
		checksum += int(b)
	}
	copy(header[148:156], fmt.Sprintf("%06o\x00 ", checksum))
}
