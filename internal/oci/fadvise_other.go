//go:build !linux

package oci

import "os"

func dropPages(_ *os.File) {}
