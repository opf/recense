//go:build !linux

package oci

import "os"

func startWriteback(_ *os.File) {}

func flushAndDropRange(_ *os.File, _, _ int64) {}
