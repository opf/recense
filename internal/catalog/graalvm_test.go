package catalog

import (
	"bytes"
	"compress/gzip"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/syftjson"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/java"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
)

type elfSymSpec struct {
	name  string
	value uint64
}

type elfBuildOptions struct {
	symType     elf.SectionType
	dataType    elf.SectionType
	shstrFlags  elf.SectionFlag
	shstrSize   uint64
	shstrChSize uint64
	fillerSyms  int
}

func buildSyntheticELF(t *testing.T, class elf.Class, order binary.ByteOrder, dataAddr uint64, dataBytes []byte, syms []elfSymSpec, opts elfBuildOptions) []byte {
	t.Helper()

	if opts.symType == 0 {
		opts.symType = elf.SHT_SYMTAB
	}
	if opts.dataType == 0 {
		opts.dataType = elf.SHT_PROGBITS
	}

	var (
		shstrtab strings.Builder
		strtab   strings.Builder
	)
	shstrtab.WriteByte(0)
	offSHNull := uint32(0)
	addSHName := func(s string) uint32 {
		off := uint32(shstrtab.Len())
		shstrtab.WriteString(s)
		shstrtab.WriteByte(0)
		return off
	}
	offSHData := addSHName(".data")
	offSHSym := addSHName(".symtab")
	if opts.symType == elf.SHT_DYNSYM {
		shstrtab.Reset()
		shstrtab.WriteByte(0)
		offSHData = addSHName(".data")
		offSHSym = addSHName(".dynsym")
	}
	offSHStr := addSHName(".strtab")
	offSHShstr := addSHName(".shstrtab")

	strtab.WriteByte(0)
	symEntries := make([]elfSymSpec, 0, 1+len(syms)+opts.fillerSyms)
	symEntries = append(symEntries, elfSymSpec{}) // STN_UNDEF
	symEntries = append(symEntries, syms...)
	for i := range opts.fillerSyms {
		symEntries = append(symEntries, elfSymSpec{
			name:  fmt.Sprintf("_ZN10clickhouse9Function%06dEv", i),
			value: 0x1000 + uint64(i)*8,
		})
	}

	var symSize int
	if class == elf.ELFCLASS64 {
		symSize = elf.Sym64Size
	} else {
		symSize = elf.Sym32Size
	}

	symBuf := make([]byte, len(symEntries)*symSize)
	for i, s := range symEntries {
		var nameOff uint32
		if s.name != "" {
			nameOff = uint32(strtab.Len())
			strtab.WriteString(s.name)
			strtab.WriteByte(0)
		}
		entry := symBuf[i*symSize : (i+1)*symSize]
		order.PutUint32(entry[0:4], nameOff)
		if class == elf.ELFCLASS64 {
			entry[4] = byte(elf.STT_OBJECT)
			order.PutUint16(entry[6:8], 1) // .data
			order.PutUint64(entry[8:16], s.value)
		} else {
			order.PutUint32(entry[4:8], uint32(s.value))
			entry[12] = byte(elf.STT_OBJECT)
			order.PutUint16(entry[14:16], 1)
		}
	}

	strBytes := []byte(strtab.String())
	shstrBytes := []byte(shstrtab.String())
	if opts.shstrFlags&elf.SHF_COMPRESSED != 0 {
		chSize := 12
		if class == elf.ELFCLASS64 {
			chSize = 24
		}
		chdr := make([]byte, chSize)
		order.PutUint32(chdr[0:4], uint32(elf.COMPRESS_ZLIB))
		if class == elf.ELFCLASS64 {
			order.PutUint64(chdr[8:16], opts.shstrChSize)
			order.PutUint64(chdr[16:24], 1)
		} else {
			order.PutUint32(chdr[4:8], uint32(opts.shstrChSize))
			order.PutUint32(chdr[8:12], 1)
		}
		shstrBytes = append(chdr, shstrBytes...)
	}

	var ehdrSize, shdrSize int
	if class == elf.ELFCLASS64 {
		ehdrSize = 64
		shdrSize = 64
	} else {
		ehdrSize = 52
		shdrSize = 40
	}

	dataOff := uint64(ehdrSize)
	symOff := dataOff + uint64(len(dataBytes))
	strOff := symOff + uint64(len(symBuf))
	shstrOff := strOff + uint64(len(strBytes))
	shoff := shstrOff + uint64(len(shstrBytes))

	out := make([]byte, shoff+uint64(5*shdrSize))
	out[0], out[1], out[2], out[3] = 0x7f, 'E', 'L', 'F'
	out[4] = byte(class)
	if order == binary.LittleEndian {
		out[5] = byte(elf.ELFDATA2LSB)
	} else {
		out[5] = byte(elf.ELFDATA2MSB)
	}
	out[6] = byte(elf.EV_CURRENT)

	eh := out[:ehdrSize]
	order.PutUint16(eh[16:18], uint16(elf.ET_EXEC))
	if class == elf.ELFCLASS64 {
		order.PutUint16(eh[18:20], uint16(elf.EM_X86_64))
		order.PutUint32(eh[20:24], uint32(elf.EV_CURRENT))
		order.PutUint64(eh[40:48], shoff)
		order.PutUint16(eh[52:54], uint16(ehdrSize))
		order.PutUint16(eh[58:60], uint16(shdrSize))
		order.PutUint16(eh[60:62], 5)
		order.PutUint16(eh[62:64], 4)
	} else {
		order.PutUint16(eh[18:20], uint16(elf.EM_386))
		order.PutUint32(eh[20:24], uint32(elf.EV_CURRENT))
		order.PutUint32(eh[32:36], uint32(shoff))
		order.PutUint16(eh[40:42], uint16(ehdrSize))
		order.PutUint16(eh[46:48], uint16(shdrSize))
		order.PutUint16(eh[48:50], 5)
		order.PutUint16(eh[50:52], 4)
	}

	copy(out[dataOff:], dataBytes)
	copy(out[symOff:], symBuf)
	copy(out[strOff:], strBytes)
	copy(out[shstrOff:], shstrBytes)

	writeShdr := func(idx int, name uint32, typ elf.SectionType, flags elf.SectionFlag, addr, off, size uint64, link, entsize uint32) {
		sh := out[shoff+uint64(idx*shdrSize) : shoff+uint64((idx+1)*shdrSize)]
		order.PutUint32(sh[0:4], name)
		order.PutUint32(sh[4:8], uint32(typ))
		if class == elf.ELFCLASS64 {
			order.PutUint64(sh[8:16], uint64(flags))
			order.PutUint64(sh[16:24], addr)
			order.PutUint64(sh[24:32], off)
			order.PutUint64(sh[32:40], size)
			order.PutUint32(sh[40:44], link)
			order.PutUint64(sh[56:64], uint64(entsize))
		} else {
			order.PutUint32(sh[8:12], uint32(flags))
			order.PutUint32(sh[12:16], uint32(addr))
			order.PutUint32(sh[16:20], uint32(off))
			order.PutUint32(sh[20:24], uint32(size))
			order.PutUint32(sh[24:28], link)
			order.PutUint32(sh[36:40], entsize)
		}
	}

	shstrReportedSize := uint64(len(shstrBytes))
	if opts.shstrSize != 0 {
		shstrReportedSize = opts.shstrSize
	}

	writeShdr(0, offSHNull, elf.SHT_NULL, 0, 0, 0, 0, 0, 0)
	writeShdr(1, offSHData, opts.dataType, elf.SHF_ALLOC|elf.SHF_WRITE, dataAddr, dataOff, uint64(len(dataBytes)), 0, 0)
	writeShdr(2, offSHSym, opts.symType, 0, 0, symOff, uint64(len(symBuf)), 3, uint32(symSize))
	writeShdr(3, offSHStr, elf.SHT_STRTAB, 0, 0, strOff, uint64(len(strBytes)), 0, 0)
	writeShdr(4, offSHShstr, elf.SHT_STRTAB, opts.shstrFlags, 0, shstrOff, shstrReportedSize, 0, 0)
	return out
}

func buildGraalVMDataSection(t *testing.T, cdxJSON []byte) (data []byte, sbomRel, lenRel uint64) {
	t.Helper()
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(cdxJSON); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	comp := gzBuf.Bytes()
	var lenBytes [8]byte
	binary.LittleEndian.PutUint64(lenBytes[:], uint64(len(comp)))

	const pad = 16
	data = make([]byte, pad+len(comp)+8+8)
	copy(data[pad:], comp)
	lenRel = uint64(pad + len(comp))
	copy(data[lenRel:], lenBytes[:])
	return data, pad, lenRel
}

const sampleCycloneDXSBOM = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "components": [
    {
      "bom-ref": "pkg:maven/io.netty/netty-transport@4.1.100.Final",
      "type": "library",
      "name": "netty-transport",
      "version": "4.1.100.Final",
      "purl": "pkg:maven/io.netty/netty-transport@4.1.100.Final"
    },
    {
      "bom-ref": "pkg:maven/io.netty/netty-common@4.1.100.Final",
      "type": "library",
      "name": "netty-common",
      "version": "4.1.100.Final",
      "purl": "pkg:maven/io.netty/netty-common@4.1.100.Final"
    }
  ],
  "dependencies": [
    {
      "ref": "pkg:maven/io.netty/netty-transport@4.1.100.Final",
      "dependsOn": ["pkg:maven/io.netty/netty-common@4.1.100.Final"]
    }
  ]
}`

func TestStreamingGraalVMCatalogerParity(t *testing.T) {
	const dataAddr = uint64(0x400000)
	dataSec, sbomRel, lenRel := buildGraalVMDataSection(t, []byte(sampleCycloneDXSBOM))
	syms := []elfSymSpec{
		{name: graalVMSymbolSBOM, value: dataAddr + sbomRel},
		{name: graalVMSymbolSBOMLength, value: dataAddr + lenRel},
		{name: graalVMSymbolVersionInfo, value: dataAddr + uint64(len(dataSec)-8)},
	}
	elfBytes := buildSyntheticELF(t, elf.ELFCLASS64, binary.LittleEndian, dataAddr, dataSec, syms, elfBuildOptions{})

	root := t.TempDir()
	binDir := filepath.Join(root, "usr", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "native-app")
	if err := os.WriteFile(binPath, elfBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	src, err := newDiskSource(context.Background(), Options{Root: root, TempDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	resolver, err := src.FileResolver(source.SquashedScope)
	if err != nil {
		t.Fatal(err)
	}

	gotPkgs, gotRels, err := newStreamingGraalVMCataloger().Catalog(context.Background(), resolver)
	if err != nil {
		t.Fatalf("streaming cataloger: %v", err)
	}
	wantPkgs, wantRels, err := java.NewNativeImageCataloger().Catalog(context.Background(), resolver)
	if err != nil {
		t.Fatalf("reference cataloger: %v", err)
	}

	if len(gotPkgs) != len(wantPkgs) || len(gotPkgs) != 2 {
		t.Fatalf("package count got=%d want=%d (ref=%d)", len(gotPkgs), 2, len(wantPkgs))
	}
	for i := range wantPkgs {
		if gotPkgs[i].Name != wantPkgs[i].Name || gotPkgs[i].Version != wantPkgs[i].Version || gotPkgs[i].PURL != wantPkgs[i].PURL {
			t.Fatalf("package[%d] mismatch got=%+v want=%+v", i, gotPkgs[i], wantPkgs[i])
		}
		gotLocs, wantLocs := gotPkgs[i].Locations.ToSlice(), wantPkgs[i].Locations.ToSlice()
		if len(gotLocs) != len(wantLocs) || len(gotLocs) != 1 || gotLocs[0].RealPath != wantLocs[0].RealPath || gotLocs[0].AccessPath != wantLocs[0].AccessPath {
			t.Fatalf("locations[%d] mismatch got=%+v want=%+v", i, gotLocs, wantLocs)
		}
	}
	if len(gotRels) != len(wantRels) || len(gotRels) == 0 {
		t.Fatalf("relationship count got=%d want=%d (non-zero)", len(gotRels), len(wantRels))
	}

	// Verify CatalogDirectory registers and selects the streaming GraalVM cataloger.
	sbomPath := filepath.Join(t.TempDir(), "sbom.json")
	if _, err := CatalogDirectory(context.Background(), Options{Root: root, OutputSBOMPath: sbomPath, TempDir: t.TempDir()}); err != nil {
		t.Fatalf("CatalogDirectory: %v", err)
	}
	f, err := os.Open(sbomPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s, _, _, err := syftjson.NewFormatDecoder().Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	assertFoundNetty(t, s)
}

func assertFoundNetty(t *testing.T, s *sbom.SBOM) {
	t.Helper()
	var found bool
	for _, p := range s.Artifacts.Packages.Sorted() {
		if p.Type == pkg.JavaPkg && p.Name == "netty-common" && p.Version == "4.1.100.Final" {
			if p.FoundBy != graalVMCatalogerName {
				t.Fatalf("FoundBy got=%q want=%q", p.FoundBy, graalVMCatalogerName)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("expected CatalogDirectory SBOM to contain netty-common@4.1.100.Final")
	}
}

func TestStreamingGraalVMCatalogerDynsymClass32AndLargeSymtab(t *testing.T) {
	const dataAddr = uint64(0x100000)
	dataSec, sbomRel, lenRel := buildGraalVMDataSection(t, []byte(sampleCycloneDXSBOM))
	syms := []elfSymSpec{
		{name: graalVMSymbolSBOM, value: dataAddr + sbomRel},
		{name: graalVMSymbolSBOMLength, value: dataAddr + lenRel},
		{name: graalVMSymbolVersionInfo, value: dataAddr + uint64(len(dataSec)-8)},
	}

	root := t.TempDir()
	binDir := filepath.Join(root, "usr", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	elf32BE := buildSyntheticELF(t, elf.ELFCLASS32, binary.BigEndian, dataAddr, dataSec, syms, elfBuildOptions{symType: elf.SHT_DYNSYM})
	if err := os.WriteFile(filepath.Join(binDir, "app32"), elf32BE, 0o755); err != nil {
		t.Fatal(err)
	}
	// Large ELF without GraalVM symbols should scan incrementally and emit zero packages.
	largeNonGraal := buildSyntheticELF(t, elf.ELFCLASS64, binary.LittleEndian, dataAddr, make([]byte, 64), nil, elfBuildOptions{fillerSyms: 50000})
	if err := os.WriteFile(filepath.Join(binDir, "big-cpp"), largeNonGraal, 0o755); err != nil {
		t.Fatal(err)
	}

	src, err := newDiskSource(context.Background(), Options{Root: root, TempDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	resolver, err := src.FileResolver(source.SquashedScope)
	if err != nil {
		t.Fatal(err)
	}

	pkgs, _, err := newStreamingGraalVMCataloger().Catalog(context.Background(), resolver)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("expected 2 packages from .dynsym 32-bit BE ELF, got %d", len(pkgs))
	}
}

func TestStreamingGraalVMELFEdgeBounds(t *testing.T) {
	const dataAddr = uint64(0x400000)
	dataSec, sbomRel, lenRel := buildGraalVMDataSection(t, []byte(sampleCycloneDXSBOM))
	loc := file.NewLocation("/usr/bin/edge")

	t.Run("missing one symbol", func(t *testing.T) {
		b := buildSyntheticELF(t, elf.ELFCLASS64, binary.LittleEndian, dataAddr, dataSec, []elfSymSpec{
			{name: graalVMSymbolSBOM, value: dataAddr + sbomRel},
			{name: graalVMSymbolSBOMLength, value: dataAddr + lenRel},
		}, elfBuildOptions{})
		pkgs, _ := extractGraalVMELF(context.Background(), bytes.NewReader(b), loc)
		if len(pkgs) != 0 {
			t.Fatalf("expected 0 packages, got %d", len(pkgs))
		}
	})

	t.Run("zero symbol value ignored", func(t *testing.T) {
		b := buildSyntheticELF(t, elf.ELFCLASS64, binary.LittleEndian, dataAddr, dataSec, []elfSymSpec{
			{name: graalVMSymbolSBOM, value: 0},
			{name: graalVMSymbolSBOMLength, value: dataAddr + lenRel},
			{name: graalVMSymbolVersionInfo, value: dataAddr + uint64(len(dataSec)-8)},
		}, elfBuildOptions{})
		pkgs, _ := extractGraalVMELF(context.Background(), bytes.NewReader(b), loc)
		if len(pkgs) != 0 {
			t.Fatalf("expected 0 packages, got %d", len(pkgs))
		}
	})

	t.Run("symbol address below data section", func(t *testing.T) {
		b := buildSyntheticELF(t, elf.ELFCLASS64, binary.LittleEndian, dataAddr, dataSec, []elfSymSpec{
			{name: graalVMSymbolSBOM, value: dataAddr - 1},
			{name: graalVMSymbolSBOMLength, value: dataAddr + lenRel},
			{name: graalVMSymbolVersionInfo, value: dataAddr + uint64(len(dataSec)-8)},
		}, elfBuildOptions{})
		pkgs, _ := extractGraalVMELF(context.Background(), bytes.NewReader(b), loc)
		if len(pkgs) != 0 {
			t.Fatalf("expected 0 packages, got %d", len(pkgs))
		}
	})

	t.Run("SHT_NOBITS .data ignored", func(t *testing.T) {
		b := buildSyntheticELF(t, elf.ELFCLASS64, binary.LittleEndian, dataAddr, dataSec, []elfSymSpec{
			{name: graalVMSymbolSBOM, value: dataAddr + sbomRel},
			{name: graalVMSymbolSBOMLength, value: dataAddr + lenRel},
			{name: graalVMSymbolVersionInfo, value: dataAddr + uint64(len(dataSec)-8)},
		}, elfBuildOptions{dataType: elf.SHT_NOBITS})
		pkgs, _ := extractGraalVMELF(context.Background(), bytes.NewReader(b), loc)
		if len(pkgs) != 0 {
			t.Fatalf("expected 0 packages, got %d", len(pkgs))
		}
	})

	t.Run("compressed .shstrtab decompression bomb rejected before elf.NewFile", func(t *testing.T) {
		b := buildSyntheticELF(t, elf.ELFCLASS64, binary.LittleEndian, dataAddr, dataSec, nil, elfBuildOptions{
			shstrFlags:  elf.SHF_COMPRESSED,
			shstrChSize: maxELFShstrtabBytes + 1,
		})
		if err := validateELFShstrtab(bytes.NewReader(b)); err == nil {
			t.Fatal("expected validateELFShstrtab to reject oversized compressed .shstrtab")
		}
		pkgs, _ := extractGraalVMELF(context.Background(), bytes.NewReader(b), loc)
		if len(pkgs) != 0 {
			t.Fatalf("expected 0 packages, got %d", len(pkgs))
		}
	})

	t.Run("huge uncompressed .shstrtab rejected before elf.NewFile", func(t *testing.T) {
		b := buildSyntheticELF(t, elf.ELFCLASS64, binary.LittleEndian, dataAddr, dataSec, nil, elfBuildOptions{
			shstrSize: maxELFShstrtabBytes + 1,
		})
		if err := validateELFShstrtab(bytes.NewReader(b)); err == nil {
			t.Fatal("expected validateELFShstrtab to reject oversized .shstrtab")
		}
	})

	t.Run("oversized sbom_length", func(t *testing.T) {
		badData := append([]byte(nil), dataSec...)
		binary.LittleEndian.PutUint64(badData[lenRel:], uint64(maxGraalVMCompressedBytes)+1)
		b := buildSyntheticELF(t, elf.ELFCLASS64, binary.LittleEndian, dataAddr, badData, []elfSymSpec{
			{name: graalVMSymbolSBOM, value: dataAddr + sbomRel},
			{name: graalVMSymbolSBOMLength, value: dataAddr + lenRel},
			{name: graalVMSymbolVersionInfo, value: dataAddr + uint64(len(badData)-8)},
		}, elfBuildOptions{})
		pkgs, _ := extractGraalVMELF(context.Background(), bytes.NewReader(b), loc)
		if len(pkgs) != 0 {
			t.Fatalf("expected 0 packages, got %d", len(pkgs))
		}
	})

	t.Run("oversized decompressed sbom", func(t *testing.T) {
		hugeData, hSbomRel, hLenRel := buildGraalVMDataSection(t, bytes.Repeat([]byte(" "), maxGraalVMDecompressedBytes+64))
		b := buildSyntheticELF(t, elf.ELFCLASS64, binary.LittleEndian, dataAddr, hugeData, []elfSymSpec{
			{name: graalVMSymbolSBOM, value: dataAddr + hSbomRel},
			{name: graalVMSymbolSBOMLength, value: dataAddr + hLenRel},
			{name: graalVMSymbolVersionInfo, value: dataAddr + uint64(len(hugeData)-8)},
		}, elfBuildOptions{})
		pkgs, _ := extractGraalVMELF(context.Background(), bytes.NewReader(b), loc)
		if len(pkgs) != 0 {
			t.Fatalf("expected 0 packages, got %d", len(pkgs))
		}
	})
}

type nonReaderAtResolver struct {
	file.Resolver
	loc  file.Location
	data []byte
}

func (r nonReaderAtResolver) FilesByMIMEType(_ ...string) ([]file.Location, error) {
	return []file.Location{r.loc}, nil
}

func (r nonReaderAtResolver) FileContentsByLocation(_ file.Location) (io.ReadCloser, error) {
	// Wrap bytes.Reader so it implements io.ReadCloser only, not io.ReaderAt.
	return io.NopCloser(struct{ io.Reader }{bytes.NewReader(r.data)}), nil
}

func TestStreamingGraalVMContextCancelAndNonReaderAtFallback(t *testing.T) {
	const dataAddr = uint64(0x400000)
	dataSec, sbomRel, lenRel := buildGraalVMDataSection(t, []byte(sampleCycloneDXSBOM))
	elfBytes := buildSyntheticELF(t, elf.ELFCLASS64, binary.LittleEndian, dataAddr, dataSec, []elfSymSpec{
		{name: graalVMSymbolSBOM, value: dataAddr + sbomRel},
		{name: graalVMSymbolSBOMLength, value: dataAddr + lenRel},
		{name: graalVMSymbolVersionInfo, value: dataAddr + uint64(len(dataSec)-8)},
	}, elfBuildOptions{})

	loc := file.NewLocation("/usr/bin/app")
	pkgs, rels, err := newStreamingGraalVMCataloger().Catalog(context.Background(), nonReaderAtResolver{loc: loc, data: elfBytes})
	if err != nil {
		t.Fatalf("non-ReaderAt fallback failed: %v", err)
	}
	if len(pkgs) != 2 || len(rels) == 0 {
		t.Fatalf("non-ReaderAt fallback got pkgs=%d rels=%d", len(pkgs), len(rels))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = newStreamingGraalVMCataloger().Catalog(ctx, nonReaderAtResolver{loc: loc, data: elfBytes})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}
