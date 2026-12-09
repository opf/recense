//go:build linux

package agent

import (
	"os"

	"golang.org/x/sys/unix"
)

func dropPageCache(file *os.File) {
	_ = unix.Fadvise(int(file.Fd()), 0, 0, unix.FADV_DONTNEED)
}
