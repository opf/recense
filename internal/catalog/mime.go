package catalog

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/anchore/syft/syft/file"
	"github.com/gabriel-vasile/mimetype"
)

const (
	mimeHeaderSize = 512
	mimeReadLimit  = 4096 // stereoscope uses mimetype v1.4.16's default.
)

// Syft v1.56.0's internal/mimetype sets. Go, Rust, ELF, and GraalVM query the
// executable set. .NET queries its executable and sharedlib entries. The
// archive task queries the archive set when recursive cataloging is enabled.
// The resolver compares canonical MIME strings, as stereoscope does.
var indexedMIMETypes = []string{
	"application/x-executable",
	"application/x-mach-binary",
	"application/x-elf",
	"application/x-sharedlib",
	"application/vnd.microsoft.portable-executable",

	"application/x-archive", "application/x-cpio", "application/x-shar",
	"application/x-iso9660-image", "application/x-sbx", "application/x-tar",
	"application/x-bzip2", "application/gzip", "application/x-lzip",
	"application/x-lzma", "application/x-lzop", "application/x-snappy-framed",
	"application/x-xz", "application/x-compress", "application/zstd",
	"application/x-7z-compressed", "application/x-ace-compressed", "application/x-astrotite-afa",
	"application/x-alz-compressed", "application/vnd.android.package-archive", "application/x-freearc",
	"application/x-arj", "application/x-b1", "application/vnd.ms-cab-compressed",
	"application/x-cfs-compressed", "application/x-dar", "application/x-dgc-compressed",
	"application/x-apple-diskimage", "application/x-gca-compressed", "application/java-archive",
	"application/x-lzh", "application/x-lzx", "application/x-rar-compressed",
	"application/x-stuffit", "application/x-stuffitx", "application/x-gtar",
	"application/x-ms-wim", "application/x-xar", "application/zip", "application/x-zoo",
}

var mimeCodes = func() map[string]byte {
	codes := make(map[string]byte, len(indexedMIMETypes))
	for i, mime := range indexedMIMETypes {
		codes[mime] = byte(i + 1)
	}
	return codes
}()

// indexedMIMEReadLimit returns the number of bytes needed to classify a candidate.
// Of Syft's 45 strings, 18 are canonical results of the pinned detector. Its
// RAR and lzip strings are aliases. The other 25 have no detector.
func indexedMIMEReadLimit(header []byte) int {
	if len(header) >= 4 && header[0] == 'P' && header[1] == 'K' &&
		(header[2] == 3 || header[2] == 5 || header[2] == 7) &&
		(header[3] == 4 || header[3] == 6 || header[3] == 8) {
		// JAR, APK, and competing ZIP subtypes search the entire detection window.
		return mimeReadLimit
	}

	// PDF takes precedence over these candidates and looks through byte 1024.
	if len(header) >= 4 {
		switch binary.BigEndian.Uint32(header) {
		case 0x7f454c46, // ELF (generic, executable, and shared library)
			0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe, // Mach-O
			0x377abcaf, // 7z
			0xfd377a58, // xz
			0x4d534346, // CAB
			0x78617221, // xar
			0x4c5a4950, // lzip
			0x52617221: // RAR
			return 1024
		}
		sig := binary.LittleEndian.Uint32(header)
		if sig >= 0xfd2fb522 && sig <= 0xfd2fb528 || sig >= 0x184d2a50 && sig <= 0x184d2a5f {
			return 1024 // Zstandard frames and skippable frames.
		}
	}
	if bytes.HasPrefix(header, []byte("MZ")) ||
		bytes.HasPrefix(header, []byte("!<arch>")) ||
		bytes.HasPrefix(header, []byte("BZh")) ||
		bytes.HasPrefix(header, []byte("\x1f\x8b")) {
		return 1024
	}
	if len(header) >= 6 && (binary.LittleEndian.Uint16(header) == 070707 ||
		bytes.HasPrefix(header, []byte("070707")) ||
		bytes.HasPrefix(header, []byte("070701")) ||
		bytes.HasPrefix(header, []byte("070702"))) {
		// MARC can take precedence over a cpio header and reads up to 2048 bytes.
		return 2048
	}
	if len(header) == mimeHeaderSize {
		// Tar can have any leading bytes. The detector requires an octal
		// checksum field even when the header has no ustar signature.
		checksum := bytes.Trim(header[148:156], " \x00")
		if len(checksum) > 0 && checksum[0] >= '0' && checksum[0] <= '7' {
			return 1024
		}
	}
	return 0
}

func (r *diskResolver) sniffIndexedMIME(rel string, buffer *[mimeReadLimit]byte) byte {
	f, err := r.openRegular(rel)
	if err != nil {
		return 0
	}
	defer closeReadOnce(f)
	return mimeCodes[detectIndexedMIME(f, buffer)]
}

func detectIndexedMIME(f *os.File, buffer *[mimeReadLimit]byte) string {
	n, err := readHeader(f, buffer[:mimeHeaderSize])
	if err != nil {
		return ""
	}
	limit := indexedMIMEReadLimit(buffer[:n])
	if limit == 0 {
		return ""
	}
	if n == mimeHeaderSize {
		// Keep each continuation read at most 3 KiB. ZIP may need a final 512 bytes.
		for n < limit {
			end := min(limit, n+3072)
			size, err := readHeader(f, buffer[n:end])
			if err != nil {
				return ""
			}
			n += size
			if n < end {
				break
			}
		}
	}
	return detectMIME(buffer[:n])
}

func (r *diskResolver) sniffMIME(rel string, buffer *[mimeReadLimit]byte) string {
	f, err := r.openRegular(rel)
	if err != nil {
		return ""
	}
	defer closeReadOnce(f)
	n, err := readHeader(f, buffer[:])
	if n == 0 || err != nil {
		return ""
	}
	return detectMIME(buffer[:n])
}

// readHeader keeps the reused buffer out of the io.Reader interface.
func readHeader(f *os.File, buffer []byte) (int, error) {
	n := 0
	for n < len(buffer) {
		size, err := f.Read(buffer[n:])
		n += size
		if err == io.EOF {
			break
		}
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func detectMIME(header []byte) string {
	mime, _, _ := strings.Cut(mimetype.Detect(header).String(), ";")
	return mime
}

func (r *diskResolver) FilesByMIMEType(types ...string) ([]file.Location, error) {
	hits := make([]file.Location, 0)
	if len(types) == 0 {
		return hits, nil
	}
	var codes [256]bool
	other := make(map[string]bool)
	for _, mime := range types {
		if code := mimeCodes[mime]; code != 0 {
			codes[code] = true
		} else if mime != "" {
			other[mime] = true
		}
	}
	err := r.readIndex(r.ctx, mimeIndex, func(code byte, pathBytes []byte) error {
		if codes[code] {
			name := string(pathBytes)
			hits = append(hits, r.location(name, name))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(other) > 0 {
		var buffer [mimeReadLimit]byte
		err := r.readIndex(r.ctx, pathIndex, func(kind byte, pathBytes []byte) error {
			if kind == regularPath {
				name := string(pathBytes)
				if other[r.sniffMIME(name, &buffer)] {
					hits = append(hits, r.location(name, name))
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].RealPath < hits[j].RealPath })
	return hits, nil
}
