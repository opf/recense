//go:build !unix

package catalog

import "io/fs"

func ownerIDs(fs.FileInfo) (uid, gid int) {
	return -1, -1
}
