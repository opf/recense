//go:build linux

package matcher

import (
	"os"

	"golang.org/x/sys/unix"
)

func dropPageCache(f *os.File) {
	_ = unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED)
}

func dropWrittenPageCache(f *os.File) {
	// DONTNEED can discard clean pages only. Write back the spool first.
	_ = f.Sync()
	dropPageCache(f)
}
