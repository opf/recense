package matcher

import (
	"context"
	"os"
)

const cacheWindow = 8 << 20

// scanFile checks cancellation and evicts pages during long reads and writes,
// including when a single package produces many candidates.
type scanFile struct {
	*os.File
	ctx          context.Context
	readBytes    int
	writtenBytes int
}

func (f *scanFile) Read(p []byte) (int, error) {
	if err := f.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := f.File.Read(p)
	f.adviseRead(n)
	return n, err
}

func (f *scanFile) ReadAt(p []byte, off int64) (int, error) {
	if err := f.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := f.File.ReadAt(p, off)
	f.adviseRead(n)
	return n, err
}

func (f *scanFile) adviseRead(n int) {
	f.readBytes += n
	if f.readBytes >= cacheWindow {
		dropPageCache(f.File)
		f.readBytes = 0
	}
}

func (f *scanFile) Write(p []byte) (int, error) {
	if err := f.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := f.File.Write(p)
	f.writtenBytes += n
	if f.writtenBytes >= cacheWindow {
		f.dropWrittenCache()
	}
	return n, err
}

func (f *scanFile) dropWrittenCache() {
	if f.writtenBytes > 0 {
		dropWrittenPageCache(f.File)
		f.writtenBytes = 0
	}
}
