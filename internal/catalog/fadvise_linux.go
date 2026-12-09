//go:build linux

package catalog

import (
	"os"

	"golang.org/x/sys/unix"
)

func dropPageCache(f *os.File) {
	_ = unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED)
}

func dropPageCacheRange(f *os.File, offset, length int64) {
	if length <= 0 {
		return
	}
	_ = unix.Fadvise(int(f.Fd()), offset, length, unix.FADV_DONTNEED)
}
