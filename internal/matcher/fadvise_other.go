//go:build !linux

package matcher

import "os"

func dropPageCache(*os.File) {}

func dropWrittenPageCache(*os.File) {}
