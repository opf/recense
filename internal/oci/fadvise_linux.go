//go:build linux

package oci

import (
	"os"

	"golang.org/x/sys/unix"
)

func startWriteback(file *os.File) {
	_ = unix.SyncFileRange(int(file.Fd()), 0, 0, unix.SYNC_FILE_RANGE_WRITE)
}

func flushAndDropRange(file *os.File, offset, length int64) {
	fd := int(file.Fd())
	flags := unix.SYNC_FILE_RANGE_WAIT_BEFORE | unix.SYNC_FILE_RANGE_WRITE | unix.SYNC_FILE_RANGE_WAIT_AFTER
	_ = unix.SyncFileRange(fd, offset, length, flags)
	_ = unix.Fadvise(fd, offset, length, unix.FADV_DONTNEED)
}
