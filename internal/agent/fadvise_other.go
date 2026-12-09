//go:build !linux

package agent

import "os"

func dropPageCache(_ *os.File) {}
