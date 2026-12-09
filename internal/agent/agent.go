package agent

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/opf/recense/internal/k8s"
	"github.com/opf/recense/internal/protocol"
)

type Config struct {
	Root, Runtime, HostID, HostName, Environment, Cluster string
	Worker, CacheDir, TempDir, DockerConfig, Platform     string
	DBListingURL, WorkerMemLimit, Output, Version         string
	Interval, Timeout, Jitter, InventoryInterval          time.Duration
	DBRefreshInterval, DBMaxAge, DBJitter                 time.Duration
	MaxExtractBytes                                       int64
	WorkerGOGC                                            int
	Once                                                  bool
	StateFile                                             string
	Kubernetes                                            k8s.Config
	snapshots                                             *snapshotSchedule
}

const (
	defaultWorkerMemLimit  = "112MiB"
	defaultWorkerGOGC      = 35
	defaultMaxExtractBytes = 2500 << 20
)

func DefaultConfig() Config {
	return Config{
		Root: "/", Runtime: "kubernetes", Worker: "recense-worker", CacheDir: "/var/lib/recense/cache",
		TempDir: os.TempDir(), Platform: "linux/" + runtime.GOARCH,
		DBRefreshInterval: 24 * time.Hour, DBMaxAge: 48 * time.Hour,
		MaxExtractBytes: defaultMaxExtractBytes,
		WorkerMemLimit:  defaultWorkerMemLimit, WorkerGOGC: defaultWorkerGOGC,
		Interval: 24 * time.Hour, InventoryInterval: 7 * 24 * time.Hour, Timeout: 90 * time.Minute,
		Jitter: 15 * time.Minute, StateFile: "/var/lib/recense/inventory-snapshots.json",
	}
}

func (c Config) dbDir() string {
	return filepath.Join(c.CacheDir, "db")
}

func Run(ctx context.Context, c Config) error {
	defaults := DefaultConfig()
	c.Root = cmp.Or(c.Root, defaults.Root)
	c.Runtime = cmp.Or(c.Runtime, defaults.Runtime)
	c.Worker = cmp.Or(c.Worker, defaults.Worker)
	c.CacheDir = cmp.Or(c.CacheDir, defaults.CacheDir)
	c.TempDir = cmp.Or(c.TempDir, defaults.TempDir)
	c.Platform = cmp.Or(c.Platform, defaults.Platform)
	c.DBRefreshInterval = cmp.Or(c.DBRefreshInterval, defaults.DBRefreshInterval)
	c.DBMaxAge = cmp.Or(c.DBMaxAge, defaults.DBMaxAge)
	c.WorkerMemLimit = cmp.Or(c.WorkerMemLimit, defaults.WorkerMemLimit)
	c.WorkerGOGC = cmp.Or(c.WorkerGOGC, defaults.WorkerGOGC)
	c.MaxExtractBytes = cmp.Or(c.MaxExtractBytes, defaults.MaxExtractBytes)
	if c.MaxExtractBytes < 0 {
		return errors.New("max-extract-bytes must be nonnegative")
	}
	if c.DBRefreshInterval < 0 || c.DBMaxAge < 0 || c.DBJitter < 0 || c.WorkerGOGC < 0 {
		return errors.New("db-refresh-interval, db-max-age, db-jitter and worker-gogc must be nonnegative")
	}
	if c.Interval <= 0 || c.Timeout <= 0 || c.InventoryInterval <= 0 || c.Jitter < 0 {
		return errors.New("interval, inventory-interval and scan-timeout must be positive; jitter must be nonnegative")
	}
	switch c.Runtime {
	case "kubernetes", "none":
	default:
		return fmt.Errorf("invalid runtime %q", c.Runtime)
	}
	for _, path := range []*string{&c.Root, &c.CacheDir, &c.TempDir} {
		absolute, err := filepath.Abs(*path)
		if err != nil {
			return err
		}
		*path = absolute
	}
	if err := os.MkdirAll(c.TempDir, 0700); err != nil {
		return fmt.Errorf("create scan scratch directory: %w", err)
	}
	reapAbandonedWorkspaces(c.TempDir)
	host, err := hostInventory(c)
	if err != nil {
		return err
	}
	c.HostID = host["host.id"].(string)
	c.HostName = host["host.name"].(string)
	e := &emitter{output: c.Output, writer: os.Stdout, base: Event{
		"host.id": c.HostID, "host.name": host["host.name"], "service.version": c.Version,
		"deployment.environment.name": c.Environment, "k8s.cluster.name": c.Cluster,
	}}
	c.snapshots, err = loadSnapshotSchedule(c.StateFile, c.InventoryInterval)
	if err != nil {
		if emitErr := e.emit("agent.error", Event{"recense.error": "inventory schedule could not be loaded; full snapshots will be sent", "recense.stage": "inventory_schedule"}); emitErr != nil {
			return emitErr
		}
	}
	// Heartbeats continue during long scans, but do not imply that scans succeeded.
	heartbeatCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	heartbeatErr := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-heartbeatCtx.Done():
				return
			case <-ticker.C:
				if err := e.emit("agent.heartbeat", nil); err != nil {
					heartbeatErr <- err
					cancel()
					return
				}
			}
		}
	}()
	if err := e.emit("agent.heartbeat", nil); err != nil {
		return err
	}
	delay := func(duration time.Duration) error {
		timer := time.NewTimer(duration)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-heartbeatErr:
			return err
		case <-timer.C:
			return nil
		}
	}
	if !c.Once {
		if err := delay(jitter(c.Jitter)); err != nil {
			return err
		}
	}
	refresh := dbRefresh{now: time.Now, waitJitter: waitDBJitter}
	for {
		err := cycle(heartbeatCtx, c, e, &refresh)
		if c.Once {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
		select {
		case err := <-heartbeatErr:
			return err
		default:
		}
		if err != nil {
			if emitErr := e.emit("agent.error", Event{"recense.error": err.Error()}); emitErr != nil {
				return emitErr
			}
		}
		// Collection uses transient JSON and compression buffers. Return their
		// pages before the daemon waits for the next cycle.
		debug.FreeOSMemory()
		if err := delay(c.Interval + jitter(c.Jitter)); err != nil {
			return err
		}
	}
}

func jitter(maximum time.Duration) time.Duration {
	if maximum <= 0 {
		return 0
	}
	return time.Duration(mathrand.Int64N(int64(maximum)))
}

type dbRefresh struct {
	next       time.Time
	now        func() time.Time
	waitJitter func(context.Context, time.Duration) error
}

func waitDBJitter(ctx context.Context, maximum time.Duration) error {
	timer := time.NewTimer(jitter(maximum))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (r *dbRefresh) check(ctx context.Context, c Config) (protocol.DBStatus, error) {
	db, statusErr := dbStatus(ctx, c)
	refreshStart := r.now()
	initial := r.next.IsZero()
	if initial && db.Valid {
		last := db.RefreshedAt
		if last.IsZero() {
			last, _ = time.Parse(time.RFC3339, db.Built)
		}
		if !last.IsZero() && !last.After(refreshStart) {
			r.next = last.Add(c.DBRefreshInterval)
		}
	}
	if statusErr == nil && db.Valid && refreshStart.Before(r.next) {
		return db, nil
	}
	if !initial && !c.Once && !refreshStart.Before(r.next) && c.DBJitter > 0 {
		if err := r.waitJitter(ctx, c.DBJitter); err != nil {
			return db, err
		}
	}

	args := []string{"db-update", "--db-dir", c.dbDir(), "--max-age", c.DBMaxAge.String()}
	if c.DBListingURL != "" {
		args = append(args, "--listing-url", c.DBListingURL)
	}
	err := runWorker(ctx, c, args, nil)
	db, statusErr = dbStatus(ctx, c)
	if err == nil && statusErr == nil && db.Valid {
		r.next = refreshStart.Add(c.DBRefreshInterval)
		return db, nil
	}
	if err == nil {
		err = cmp.Or(statusErr, errNoDB)
	}
	r.next = refreshStart
	db.Stale = db.Valid
	db.RefreshError = err.Error()
	return db, err
}

func dbStatus(ctx context.Context, c Config) (protocol.DBStatus, error) {
	var db *protocol.DBStatus
	args := []string{"db-status", "--db-dir", c.dbDir(), "--max-age", c.DBMaxAge.String()}
	err := runWorker(ctx, c, args, func(line []byte) error {
		if db != nil || json.Unmarshal(line, &db) != nil || db == nil {
			return errors.New("invalid recense-worker DB status")
		}
		return nil
	})
	if err != nil {
		return protocol.DBStatus{}, err
	}
	if db == nil {
		return protocol.DBStatus{}, errors.New("recense-worker DB status is missing")
	}
	if db.RefreshError != "" {
		db.RefreshError = "recense-worker reported a previous DB refresh failure"
	}
	return *db, nil
}

func cycle(ctx context.Context, c Config, e *emitter, refresh *dbRefresh) error {
	id, err := newID()
	if err != nil {
		return err
	}
	var failures, missed int
	var firstFailure error
	fail := func(err error) {
		failures++
		firstFailure = cmp.Or(firstFailure, err)
	}
	emit := func(kind string, fields Event) error {
		fields["recense.collection.id"] = id
		return e.emit(kind, fields)
	}

	db, err := refresh.check(ctx, c)
	if err != nil {
		fail(err)
		if err := emit("agent.error", Event{"recense.stage": "db_refresh", "recense.error": err.Error()}); err != nil {
			return err
		}
	}

	host, err := hostInventory(c)
	if err != nil {
		return err
	}
	if err := emit("host.inventory", host); err != nil {
		return err
	}
	updates := checkUpdates(ctx, c)
	if err := emit("host.updates", updates); err != nil {
		return err
	}
	if updates["recense.status"] == "failed" {
		fail(errors.New("update check failed"))
	}

	scanTarget := func(t target, cache *imageCache) {
		if err := scan(ctx, c, e, t, db, cache); err != nil {
			fail(err)
			if errors.Is(err, errNoImageDigest) || errors.Is(err, errNoDB) {
				missed++
			}
		}
	}
	scanTarget(target{Kind: "host", ID: c.HostID}, nil)
	if c.Runtime == "kubernetes" {
		cfg := c.Kubernetes
		cfg.NodeName = c.HostName
		containers, err := k8s.DiscoverNodeContainers(ctx, cfg)
		discovery := Event{"recense.target.container.runtime": "kubernetes"}
		if err != nil {
			fail(err)
			discovery["recense.status"] = "failed"
			discovery["recense.error"] = err.Error()
		} else {
			for _, container := range containers {
				if err := emit("container.inventory", containerFields(container)); err != nil {
					return err
				}
			}
			discovery["recense.status"] = "success"
			discovery["recense.discovery.container_count"] = len(containers)
		}
		if err := emit("container.discovery_completed", discovery); err != nil {
			return err
		}

		var cache *imageCache
		if len(containers) != 0 && db.Valid && db.Digest != "" {
			cache, err = openImageCache(c.CacheDir, defaultImageCacheBytes)
			if err != nil {
				if err := emit("agent.error", Event{"recense.stage": "image_cache", "recense.error": "could not open node image cache"}); err != nil {
					return err
				}
			} else {
				defer cache.lock.Close()
			}
		}
		for _, container := range containers {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			scanTarget(target{
				Kind: "container", ID: container.ID, ImageReference: container.ImageReference, Fields: containerFields(container),
			}, cache)
		}
	} else if err := emit("container.discovery_completed", Event{
		"recense.status": "success", "recense.target.container.runtime": "none", "recense.discovery.container_count": 0,
	}); err != nil {
		return err
	}

	status := "success"
	if failures > 0 {
		status = "failed"
	}
	if err := emit("agent.collection_completed", Event{
		"recense.status": status, "recense.collection.failure_count": failures, "recense.collection.missed_count": missed,
	}); err != nil {
		return err
	}
	return firstFailure
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func containerFields(c k8s.Container) Event {
	return Event{
		"recense.target.container.id":       c.ID,
		"recense.target.container.name":     c.Name,
		"recense.target.container.runtime":  c.Runtime,
		"recense.target.image.id":           c.ImageID,
		"recense.target.image.name":         c.ImageName,
		"recense.target.image.reference":    c.ImageReference,
		"recense.target.k8s.namespace.name": c.PodNamespace,
		"recense.target.k8s.pod.name":       c.PodName,
		"recense.target.k8s.container.name": c.Name,
	}
}
