package agent

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const maxWorkerLine = 16 << 20
const scanWorkspacePrefix = "recense-scan-"
const workspaceLockName = ".lock"
const tempDirLockName = ".recense-temp.lock"

func lockTempDir(tempDir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(tempDir, tempDirLockName), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func lockWorkspace(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, workspaceLockName), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func createScanWorkspace(tempDir string) (string, *os.File, error) {
	dirLock, err := lockTempDir(tempDir)
	if err != nil {
		return "", nil, err
	}
	defer dirLock.Close()

	workspace, err := os.MkdirTemp(tempDir, scanWorkspacePrefix+"*")
	if err != nil {
		return "", nil, err
	}
	lockFile, err := lockWorkspace(workspace)
	if err != nil {
		_ = os.RemoveAll(workspace)
		return "", nil, err
	}
	return workspace, lockFile, nil
}

func reapAbandonedWorkspaces(tempDir string) {
	dirLock, err := lockTempDir(tempDir)
	if err != nil {
		return
	}
	defer dirLock.Close()

	entries, err := os.ReadDir(tempDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || (!strings.HasPrefix(name, scanWorkspacePrefix) && !strings.HasPrefix(name, "recense-worker-")) {
			continue
		}
		dir := filepath.Join(tempDir, name)
		lockFile, err := lockWorkspace(dir)
		if err != nil {
			// Active workspace owned by another process (or already removed).
			continue
		}
		_ = os.RemoveAll(dir)
		_ = lockFile.Close()
	}
}

func workerPath(name string) (string, error) {
	if filepath.Base(name) == name {
		if executable, err := os.Executable(); err == nil {
			beside := filepath.Join(filepath.Dir(executable), name)
			if name, err := exec.LookPath(beside); err == nil {
				return name, nil
			}
		}
	}
	return exec.LookPath(name)
}

func workerEnv(c Config, operation, tempDir string) []string {
	memLimit := cmp.Or(c.WorkerMemLimit, defaultWorkerMemLimit)
	gogc := c.WorkerGOGC
	if operation == "db-update" && (c.WorkerMemLimit == "" || c.WorkerMemLimit == defaultWorkerMemLimit) {
		// Anchore's v6 zstd archive uses a 128 MiB sliding window; avoid GC thrashing below it.
		memLimit = "140MiB"
		if gogc > 15 || gogc == 0 {
			gogc = 15
		}
	}
	env := []string{"LC_ALL=C", "LANG=C", "GOMAXPROCS=1", "GOMEMLIMIT=" + memLimit,
		"GOGC=" + strconv.Itoa(gogc)}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case "PATH", "HOME", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY":
			env = append(env, entry)
		case "TMPDIR":
			if tempDir == "" {
				env = append(env, entry)
			}
		case "DOCKER_CONFIG":
			if c.DockerConfig == "" {
				env = append(env, entry)
			}
		default:
			if strings.HasPrefix(key, "AWS_") || strings.HasPrefix(key, "KUBERNETES_") {
				env = append(env, entry)
			}
		}
	}
	if tempDir != "" {
		env = append(env, "TMPDIR="+tempDir)
	}
	if c.DockerConfig != "" {
		env = append(env, "DOCKER_CONFIG="+c.DockerConfig)
	}
	return env
}

func readLines(ctx context.Context, r io.Reader, consume func([]byte) error) error {
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 32<<10), maxWorkerLine)
	for lines.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := consume(lines.Bytes()); err != nil {
			return err
		}
	}
	if lines.Err() != nil {
		return errors.New("could not read JSON lines or a line exceeded 16 MiB")
	}
	return ctx.Err()
}

func runWorker(ctx context.Context, c Config, args []string, consume func([]byte) error) error {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	path, err := workerPath(c.Worker)
	if err != nil {
		return errors.New("recense-worker executable not found or not executable")
	}
	op := args[0]
	var workspace string
	if op == "scan-dir" || op == "scan-image" {
		var lockFile *os.File
		workspace, lockFile, err = createScanWorkspace(c.TempDir)
		if err != nil {
			return fmt.Errorf("recense-worker %s: could not create scan workspace", op)
		}
		// Hold the lock until after Wait and removal so concurrent startups never reap an active scan.
		defer func() {
			_ = os.RemoveAll(workspace)
			_ = lockFile.Close()
		}()
		args = append(args, "--temp-dir", workspace)
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = workerEnv(c, op, workspace)
	// Give the worker a chance to clean up its scratch directory on cancellation.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	// The worker can include registry credentials in diagnostics. Leave stderr on the null device.
	if consume == nil {
		return workerError(ctx, op, cmd.Run())
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("recense-worker %s: could not open stdout", op)
	}
	defer stdout.Close()
	if err := cmd.Start(); err != nil {
		return workerError(ctx, op, err)
	}
	stop := context.AfterFunc(ctx, func() { stdout.Close() })
	defer stop()

	readErr := readLines(ctx, stdout, consume)
	ctxErr := ctx.Err()
	if readErr != nil {
		cancel()
	}
	waitErr := cmd.Wait()
	if ctxErr != nil {
		return workerError(ctx, op, ctxErr)
	}
	if readErr != nil {
		return readErr
	}
	return workerError(ctx, op, waitErr)
}

func workerError(ctx context.Context, operation string, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("recense-worker %s: %w", operation, ctx.Err())
	}
	if err == nil {
		return nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() >= 0 {
		return fmt.Errorf("recense-worker %s exited with status %d", operation, exit.ExitCode())
	}
	return fmt.Errorf("recense-worker %s failed", operation)
}
