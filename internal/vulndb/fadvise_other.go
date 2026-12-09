//go:build !linux

package vulndb

import "os"

func flushPages(_ *os.File, _, _ int64) error { return nil }

func dropPages(_ *os.File, _, _ int64) {}
