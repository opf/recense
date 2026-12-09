package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/opf/recense/internal/agent"
)

var version = "dev"

func main() {
	// Collection streams one target at a time. Keep the daemon's scheduler small.
	if os.Getenv("GOMAXPROCS") == "" {
		runtime.GOMAXPROCS(1)
	}
	c := agent.DefaultConfig()
	flag.StringVar(&c.Root, "root", c.Root, "host filesystem root (use /host in Kubernetes)")
	flag.StringVar(&c.Runtime, "runtime", c.Runtime, "container discovery: kubernetes or none")
	flag.StringVar(&c.HostID, "host-id", c.HostID, "stable host ID (defaults to host machine-id)")
	flag.StringVar(&c.HostName, "host-name", c.HostName, "host name (defaults to host hostname)")
	flag.StringVar(&c.Environment, "environment", c.Environment, "environment label")
	flag.StringVar(&c.Cluster, "cluster", c.Cluster, "Kubernetes cluster name")
	flag.StringVar(&c.Worker, "worker", c.Worker, "scanner worker executable")
	flag.StringVar(&c.CacheDir, "cache-dir", c.CacheDir, "node-local advisory database and image cache directory")
	flag.StringVar(&c.TempDir, "temp-dir", c.TempDir, "worker scratch directory")
	flag.Int64Var(&c.MaxExtractBytes, "max-extract-bytes", c.MaxExtractBytes, "maximum total bytes extracted from image layers")
	flag.StringVar(&c.DockerConfig, "docker-config", c.DockerConfig, "registry credentials directory (defaults to DOCKER_CONFIG)")
	flag.StringVar(&c.Platform, "platform", c.Platform, "image platform (OS/architecture[/variant])")
	flag.StringVar(&c.DBListingURL, "db-listing-url", c.DBListingURL, "advisory database listing URL")
	flag.DurationVar(&c.DBRefreshInterval, "db-refresh-interval", c.DBRefreshInterval, "minimum time between advisory database refreshes")
	flag.DurationVar(&c.DBMaxAge, "db-max-age", c.DBMaxAge, "age after which the advisory database is marked stale")
	flag.DurationVar(&c.DBJitter, "db-jitter", c.DBJitter, "maximum random wait before scheduled database refreshes")
	flag.StringVar(&c.WorkerMemLimit, "worker-mem-limit", c.WorkerMemLimit, "Go soft memory limit for worker processes")
	flag.IntVar(&c.WorkerGOGC, "worker-gogc", c.WorkerGOGC, "Go garbage collection target percentage for workers")
	flag.StringVar(&c.Output, "output", c.Output, "append JSON Lines to this file instead of stdout")
	flag.DurationVar(&c.Interval, "interval", c.Interval, "time between completed collection cycles")
	flag.DurationVar(&c.InventoryInterval, "inventory-interval", c.InventoryInterval, "minimum time between full package snapshots per target")
	flag.StringVar(&c.StateFile, "state-file", c.StateFile, "disposable inventory schedule file")
	flag.DurationVar(&c.Timeout, "scan-timeout", c.Timeout, "timeout per worker invocation")
	flag.DurationVar(&c.Jitter, "jitter", c.Jitter, "maximum random delay before startup and each cycle")
	flag.BoolVar(&c.Once, "once", c.Once, "collect once and exit; nonzero on collection failure")
	showVersion := flag.Bool("version", false, "print version")

	flag.Parse()
	explicit := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	flag.VisitAll(func(f *flag.Flag) {
		if explicit[f.Name] {
			return
		}
		key := "RECENSE_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if value, ok := os.LookupEnv(key); ok && value != "" {
			if err := f.Value.Set(value); err != nil {
				fmt.Fprintln(os.Stderr, "invalid value for "+key)
				os.Exit(2)
			}
		}
	})
	if *showVersion {
		fmt.Println(version)
		return
	}
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "unexpected arguments")
		os.Exit(2)
	}
	c.Version = version
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := agent.Run(ctx, c); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
