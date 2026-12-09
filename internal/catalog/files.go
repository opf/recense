package catalog

import (
	"errors"
	"os"
)

type readOnceFile struct{ *os.File }

func (f readOnceFile) Close() error {
	return closeReadOnce(f.File)
}

func closeReadOnce(f *os.File) error {
	dropPageCache(f)
	return f.Close()
}

const pageCacheFlushInterval = 4 << 20

type flushingFileWriter struct {
	file    *os.File
	written int64
	flushed int64
}

func (w *flushingFileWriter) Write(p []byte) (int, error) {
	n, err := w.file.Write(p)
	w.written += int64(n)
	if err == nil && w.written-w.flushed >= pageCacheFlushInterval {
		if syncErr := w.file.Sync(); syncErr != nil {
			return n, syncErr
		}
		dropPageCacheRange(w.file, w.flushed, w.written-w.flushed)
		w.flushed = w.written
	}
	return n, err
}

func closeWrittenFile(f *os.File) error {
	// Linux can only evict clean pages. Flush writes before advising eviction.
	return errors.Join(f.Sync(), closeReadOnce(f))
}
