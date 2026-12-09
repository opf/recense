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
	"math"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/java"
)

const (
	graalVMCatalogerName        = "graalvm-native-image-cataloger"
	graalVMSymbolSBOM           = "sbom"
	graalVMSymbolSBOMLength     = "sbom_length"
	graalVMSymbolVersionInfo    = "__svm_version_info"
	maxGraalVMDecompressedBytes = 16 << 20
	maxGraalVMCompressedBytes   = maxGraalVMDecompressedBytes + (64 << 10)
	maxELFShstrtabBytes         = 4 << 20
	symScanChunkTargetBytes     = 64 << 10
)

var executableMIMETypes = []string{
	"application/x-executable",
	"application/x-mach-binary",
	"application/x-elf",
	"application/x-sharedlib",
	"application/vnd.microsoft.portable-executable",
}

type streamingGraalVMCataloger struct{}

var _ pkg.Cataloger = (*streamingGraalVMCataloger)(nil)

func newStreamingGraalVMCataloger() pkg.Cataloger {
	return &streamingGraalVMCataloger{}
}

func (c *streamingGraalVMCataloger) Name() string {
	return graalVMCatalogerName
}

func (c *streamingGraalVMCataloger) Catalog(ctx context.Context, resolver file.Resolver) ([]pkg.Package, []artifact.Relationship, error) {
	locations, err := resolver.FilesByMIMEType(executableMIMETypes...)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to find binaries by mime types: %w", err)
	}

	var (
		pkgs          []pkg.Package
		relationships []artifact.Relationship
		fallback      pkg.Cataloger
	)
	for _, location := range locations {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		ra, isELF, err := openELFReaderAt(resolver, location)
		if err != nil {
			continue
		}
		if ra != nil && isELF {
			newPkgs, newRels := extractGraalVMELF(ctx, ra, location)
			_ = ra.Close()
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			pkgs = append(pkgs, newPkgs...)
			relationships = append(relationships, newRels...)
			continue
		}
		if ra != nil {
			_ = ra.Close()
		}

		if fallback == nil {
			fallback = java.NewNativeImageCataloger()
		}
		newPkgs, newRels, err := fallback.Catalog(ctx, singleLocationResolver{
			Resolver: resolver,
			location: location,
		})
		if err != nil {
			return nil, nil, err
		}
		pkgs = append(pkgs, newPkgs...)
		relationships = append(relationships, newRels...)
	}

	return pkgs, relationships, nil
}

type readCloseAt interface {
	io.ReaderAt
	io.Closer
}

func openELFReaderAt(resolver file.Resolver, location file.Location) (readCloseAt, bool, error) {
	rc, err := resolver.FileContentsByLocation(location)
	if err != nil {
		return nil, false, err
	}
	ra, ok := rc.(readCloseAt)
	if !ok {
		_ = rc.Close()
		return nil, false, nil
	}
	var magic [4]byte
	if n, err := ra.ReadAt(magic[:], 0); n < 4 || (err != nil && !errors.Is(err, io.EOF)) {
		_ = ra.Close()
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, false, err
	}
	isELF := magic == [4]byte{0x7f, 'E', 'L', 'F'}
	return ra, isELF, nil
}

type singleLocationResolver struct {
	file.Resolver
	location file.Location
}

func (r singleLocationResolver) FilesByMIMEType(_ ...string) ([]file.Location, error) {
	return []file.Location{r.location}, nil
}

// Bound .shstrtab before elf.NewFile, which eagerly decompresses and reads the whole section.
func validateELFShstrtab(ra io.ReaderAt) error {
	var ident [elf.EI_NIDENT]byte
	if err := readFullAt(ra, ident[:], 0); err != nil {
		return err
	}
	if string(ident[:4]) != elf.ELFMAG {
		return errors.New("not an ELF file")
	}
	var order binary.ByteOrder
	switch elf.Data(ident[elf.EI_DATA]) {
	case elf.ELFDATA2LSB:
		order = binary.LittleEndian
	case elf.ELFDATA2MSB:
		order = binary.BigEndian
	default:
		return errors.New("unsupported ELF byte order")
	}

	var (
		is64     bool
		shoff    uint64
		shentsz  uint16
		shnum    uint64
		shstrndx uint64
	)
	switch elf.Class(ident[elf.EI_CLASS]) {
	case elf.ELFCLASS64:
		is64 = true
		var hdr [64]byte
		if err := readFullAt(ra, hdr[:], 0); err != nil {
			return err
		}
		shoff = order.Uint64(hdr[40:48])
		shentsz = order.Uint16(hdr[58:60])
		shnum = uint64(order.Uint16(hdr[60:62]))
		shstrndx = uint64(order.Uint16(hdr[62:64]))
		if shentsz != 64 {
			return errors.New("invalid ELF64 section header size")
		}
	case elf.ELFCLASS32:
		var hdr [52]byte
		if err := readFullAt(ra, hdr[:], 0); err != nil {
			return err
		}
		shoff = uint64(order.Uint32(hdr[32:36]))
		shentsz = order.Uint16(hdr[46:48])
		shnum = uint64(order.Uint16(hdr[48:50]))
		shstrndx = uint64(order.Uint16(hdr[50:52]))
		if shentsz != 40 {
			return errors.New("invalid ELF32 section header size")
		}
	default:
		return errors.New("unsupported ELF class")
	}

	if shoff == 0 {
		return nil
	}
	if shnum == 0 || shstrndx == uint64(elf.SHN_XINDEX) {
		sec0Off, ok := addUint64Int64(shoff, 0)
		if !ok {
			return errors.New("ELF section table offset overflow")
		}
		var sec0 [64]byte
		if err := readFullAt(ra, sec0[:shentsz], sec0Off); err != nil {
			return err
		}
		if shnum == 0 {
			if is64 {
				shnum = order.Uint64(sec0[32:40])
			} else {
				shnum = uint64(order.Uint32(sec0[20:24]))
			}
		}
		if shstrndx == uint64(elf.SHN_XINDEX) {
			if is64 {
				shstrndx = uint64(order.Uint32(sec0[40:44]))
			} else {
				shstrndx = uint64(order.Uint32(sec0[24:28]))
			}
		}
	}
	if shstrndx == 0 || shstrndx >= shnum {
		return nil
	}
	if shstrndx > math.MaxUint64/uint64(shentsz) {
		return errors.New("ELF .shstrtab header offset overflow")
	}
	shstrHdrOff, ok := addUint64Int64(shoff, shstrndx*uint64(shentsz))
	if !ok {
		return errors.New("ELF .shstrtab header offset overflow")
	}

	var (
		shdr    [64]byte
		shType  uint32
		shFlags uint64
		shData  uint64
		shSize  uint64
	)
	if err := readFullAt(ra, shdr[:shentsz], shstrHdrOff); err != nil {
		return err
	}
	shType = order.Uint32(shdr[4:8])
	if is64 {
		shFlags = order.Uint64(shdr[8:16])
		shData = order.Uint64(shdr[24:32])
		shSize = order.Uint64(shdr[32:40])
	} else {
		shFlags = uint64(order.Uint32(shdr[8:12]))
		shData = uint64(order.Uint32(shdr[16:20]))
		shSize = uint64(order.Uint32(shdr[20:24]))
	}
	if shType == uint32(elf.SHT_NOBITS) || shSize == 0 {
		return nil
	}
	if shSize > maxELFShstrtabBytes {
		return fmt.Errorf("ELF .shstrtab size %d exceeds %d-byte limit", shSize, maxELFShstrtabBytes)
	}
	if shFlags&uint64(elf.SHF_COMPRESSED) != 0 {
		chOff, ok := addUint64Int64(shData, 0)
		if !ok {
			return errors.New("ELF compressed .shstrtab offset overflow")
		}
		if is64 {
			var ch [24]byte
			if err := readFullAt(ra, ch[:], chOff); err != nil {
				return err
			}
			if chSize := order.Uint64(ch[8:16]); chSize > maxELFShstrtabBytes {
				return fmt.Errorf("ELF compressed .shstrtab size %d exceeds %d-byte limit", chSize, maxELFShstrtabBytes)
			}
		} else {
			var ch [12]byte
			if err := readFullAt(ra, ch[:], chOff); err != nil {
				return err
			}
			if chSize := uint64(order.Uint32(ch[4:8])); chSize > maxELFShstrtabBytes {
				return fmt.Errorf("ELF compressed .shstrtab size %d exceeds %d-byte limit", chSize, maxELFShstrtabBytes)
			}
		}
	}
	return nil
}

func extractGraalVMELF(ctx context.Context, ra io.ReaderAt, location file.Location) (pkgs []pkg.Package, relationships []artifact.Relationship) {
	defer func() {
		if recover() != nil {
			pkgs = nil
			relationships = nil
		}
	}()

	if err := validateELFShstrtab(ra); err != nil {
		return nil, nil
	}
	ef, err := elf.NewFile(ra)
	if err != nil || ef == nil {
		return nil, nil
	}

	sbomAddr, lengthAddr, ok := findGraalVMSymbols(ctx, ra, ef)
	if !ok {
		return nil, nil
	}

	dataSec := ef.Section(".data")
	if dataSec == nil || dataSec.Type == elf.SHT_NOBITS || dataSec.Flags&elf.SHF_COMPRESSED != 0 {
		return nil, nil
	}
	if sbomAddr < dataSec.Addr || lengthAddr < dataSec.Addr {
		return nil, nil
	}
	sbomOff := sbomAddr - dataSec.Addr
	lenOff := lengthAddr - dataSec.Addr
	if lenOff > dataSec.Size || dataSec.Size-lenOff < 8 {
		return nil, nil
	}

	lenFileOff, ok := addUint64Int64(dataSec.Offset, lenOff)
	if !ok {
		return nil, nil
	}
	var lenBuf [8]byte
	if err := readFullAt(ra, lenBuf[:], lenFileOff); err != nil {
		return nil, nil
	}
	storedLen := binary.LittleEndian.Uint64(lenBuf[:])
	if storedLen == 0 || storedLen > maxGraalVMCompressedBytes {
		return nil, nil
	}
	if sbomOff > dataSec.Size || storedLen > dataSec.Size-sbomOff {
		return nil, nil
	}

	sbomFileOff, ok := addUint64Int64(dataSec.Offset, sbomOff)
	if !ok {
		return nil, nil
	}
	gz, err := gzip.NewReader(io.NewSectionReader(ra, sbomFileOff, int64(storedLen)))
	if err != nil {
		return nil, nil
	}
	defer gz.Close()

	raw, err := io.ReadAll(io.LimitReader(gz, maxGraalVMDecompressedBytes+1))
	if err != nil || len(raw) > maxGraalVMDecompressedBytes {
		return nil, nil
	}

	decoded, _, _, err := cyclonedxjson.NewFormatDecoder().Decode(bytes.NewReader(raw))
	if err != nil || decoded == nil {
		return nil, nil
	}
	for p := range decoded.Artifacts.Packages.Enumerate() {
		p.Locations.Add(location)
		pkgs = append(pkgs, p)
	}
	return pkgs, decoded.Relationships
}

func findGraalVMSymbols(ctx context.Context, ra io.ReaderAt, ef *elf.File) (sbomAddr, lenAddr uint64, found bool) {
	var entrySize int
	switch ef.Class {
	case elf.ELFCLASS64:
		entrySize = elf.Sym64Size
	case elf.ELFCLASS32:
		entrySize = elf.Sym32Size
	default:
		return 0, 0, false
	}

	chunkSize := (symScanChunkTargetBytes / entrySize) * entrySize
	chunk := make([]byte, chunkSize)
	var nameBuf [20]byte
	var svmVersionAddr uint64

	for _, sec := range ef.Sections {
		if sec.Type != elf.SHT_SYMTAB && sec.Type != elf.SHT_DYNSYM {
			continue
		}
		if sec.Flags&elf.SHF_COMPRESSED != 0 || sec.Size < uint64(entrySize) {
			continue
		}
		if sec.Link >= uint32(len(ef.Sections)) {
			continue
		}
		strSec := ef.Sections[sec.Link]
		if strSec.Type != elf.SHT_STRTAB || strSec.Flags&elf.SHF_COMPRESSED != 0 || strSec.Size == 0 {
			continue
		}

		usable := (sec.Size / uint64(entrySize)) * uint64(entrySize)
		for pos := uint64(0); pos < usable; {
			if ctx.Err() != nil {
				return 0, 0, false
			}
			nBytes := int(min(uint64(chunkSize), usable-pos))
			fileOff, ok := addUint64Int64(sec.Offset, pos)
			if !ok {
				break
			}
			if err := readFullAt(ra, chunk[:nBytes], fileOff); err != nil {
				break
			}
			for i := 0; i < nBytes; i += entrySize {
				entry := chunk[i : i+entrySize]
				stName := ef.ByteOrder.Uint32(entry[0:4])
				if stName == 0 || uint64(stName) >= strSec.Size {
					continue
				}
				var stValue uint64
				if ef.Class == elf.ELFCLASS64 {
					stValue = ef.ByteOrder.Uint64(entry[8:16])
				} else {
					stValue = uint64(ef.ByteOrder.Uint32(entry[4:8]))
				}
				if stValue == 0 {
					continue
				}

				strFileOff, ok := addUint64Int64(strSec.Offset, uint64(stName))
				if !ok {
					continue
				}
				toRead := int(min(uint64(len(nameBuf)), strSec.Size-uint64(stName)))
				n, readErr := ra.ReadAt(nameBuf[:toRead], strFileOff)
				if n == 0 || (readErr != nil && !errors.Is(readErr, io.EOF)) {
					continue
				}
				b := nameBuf[:n]
				nul := bytes.IndexByte(b, 0)
				if nul <= 0 {
					continue
				}
				switch string(b[:nul]) {
				case graalVMSymbolSBOM:
					sbomAddr = stValue
				case graalVMSymbolSBOMLength:
					lenAddr = stValue
				case graalVMSymbolVersionInfo:
					svmVersionAddr = stValue
				default:
					continue
				}
				if sbomAddr != 0 && lenAddr != 0 && svmVersionAddr != 0 {
					return sbomAddr, lenAddr, true
				}
			}
			pos += uint64(nBytes)
		}
	}
	return 0, 0, false
}

func addUint64Int64(a, b uint64) (int64, bool) {
	if a > math.MaxInt64 || b > math.MaxInt64-a {
		return 0, false
	}
	return int64(a + b), true
}

func readFullAt(ra io.ReaderAt, dst []byte, off int64) error {
	n, err := ra.ReadAt(dst, off)
	if n == len(dst) && (err == nil || errors.Is(err, io.EOF)) {
		return nil
	}
	if err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}
