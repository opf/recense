//go:build linux

package oci

import (
	"os"

	"golang.org/x/sys/unix"
)

func dropPages(file *os.File) {
	_ = unix.Fadvise(int(file.Fd()), 0, 0, unix.FADV_DONTNEED)
}
