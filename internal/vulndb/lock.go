package vulndb

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const lockFilename = ".update.lock"

// RLock holds a shared lock on an existing cache until the returned function is called.
func RLock(cacheDir string) (func() error, error) {
	return RLockContext(context.Background(), cacheDir)
}

// RLockContext is like RLock but stops waiting if ctx is canceled.
func RLockContext(ctx context.Context, cacheDir string) (func() error, error) {
	if cacheDir == "" {
		return nil, errors.New("Grype cache directory is required")
	}
	file, err := lockCache(ctx, cacheDir, false)
	if err != nil {
		return nil, err
	}
	return file.Close, nil
}

func lockCache(ctx context.Context, dir string, exclusive bool) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, lockFilename)
	mode := unix.LOCK_SH
	var file *os.File
	var err error
	if exclusive {
		mode = unix.LOCK_EX
		file, err = os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	} else {
		file, err = os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			file, err = os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o600)
		}
	}
	if err != nil {
		return nil, err
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			file.Close()
			return nil, err
		}
		err = unix.Flock(int(file.Fd()), mode|unix.LOCK_NB)
		if err == nil {
			return file, nil
		}
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			file.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			file.Close()
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}
