//go:build !linux

package catalog

import "os"

func dropPageCache(*os.File) {}

func dropPageCacheRange(*os.File, int64, int64) {}
