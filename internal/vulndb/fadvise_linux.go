//go:build linux

package vulndb

import (
	"os"

	"golang.org/x/sys/unix"
)

func flushPages(file *os.File, offset, size int64) error {
	// DONTNEED only discards clean pages, so flush each batch first.
	if err := unix.Fdatasync(int(file.Fd())); err != nil {
		return err
	}
	dropPages(file, offset, size)
	return nil
}

func dropPages(file *os.File, offset, size int64) {
	if size > 0 {
		_ = unix.Fadvise(int(file.Fd()), offset, size, unix.FADV_DONTNEED)
	}
}
