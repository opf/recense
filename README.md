# Recense

Know which machines and containers you run, what software they contain, and which known vulnerabilities affect them.

Recense is a Go agent that writes structured JSON logs to an OpenTelemetry or SigNoz pipeline. It embeds Syft for software inventory and Grype for vulnerability matching inside a short-lived worker process so each node stays within **256 MiB memory and 250m CPU**. No database, dashboard, or central Recense server is required.

## Architecture

Recense runs as two static binaries:

- `recense` is the long-lived daemon. It emits heartbeats, schedules daily vulnerability scans and weekly package snapshots, discovers Kubernetes pods on its node, refreshes the local advisory database, and caches image scan results across replicas. Idle daemon RSS stays well below 32 MiB.
- `recense-worker` runs one target at a time, streams packages and findings over stdout as NDJSON, and exits so the operating system reclaims all scanner memory between scans. It uses a disk-backed file index instead of an in-memory file tree and matches packages against the on-disk Grype database in bounded pages.

## Install on Kubernetes

For Linux Kubernetes nodes (such as EKS or Scaleway Kapsule):

```sh
helm upgrade --install recense \
  https://github.com/opf/recense/releases/download/v0.3.0/recense-0.3.0.tgz \
  --namespace recense --create-namespace \
  --set clusterName=production-eks \
  --set environment=production
```

Key chart settings:

- `hostPackageDatabase`: set to `/var/lib/dpkg` on Debian/Ubuntu nodes (default), `/var/lib/rpm` on RPM/AL2023 nodes, or `""` to disable host package database mounts.
- `hostReadOnlyDirs` / `extraHostReadOnlyDirs`: scoped host directories mounted with `readOnly: true` and `recursiveReadOnly: Enabled` (defaults to `/usr`, `/opt`, and `/boot`). Root (`/`), `/etc`, runtime sockets, and container storage paths are rejected by the chart.
- `runtime`: `kubernetes` (default) discovers running containers from read-only Kubernetes Pod metadata on the local node (`list` on `pods` only). Set `runtime=none` for host-only scanning with no service account token or RBAC.
- `registryCredentialsSecret`: optional Secret containing `.dockerconfigjson` for private registries. AWS ECR also supports Pod Identity, IRSA, or node instance credentials.

The DaemonSet runs with `appArmorProfile: RuntimeDefault`, `readOnlyRootFilesystem: true`, `DAC_READ_SEARCH` only (no `SYS_PTRACE`, no privileged mode, no host `/` mount, no CRI/Docker socket), priority `-1000`, and default limits of **250m CPU and 256 MiB memory**.

Cache (`emptyDir`, 8 GiB limit) holds the single node-local Grype vulnerability database, the weekly snapshot schedule, and the bounded node-local image result cache. Temporary storage (`emptyDir`, 3 GiB limit) holds one extracted image rootfs and temporary SBOM at a time.

## Install on a VM

Linux amd64 and arm64, with systemd. Release archives include `recense` and `recense-worker`.

```sh
curl -fsSLO https://github.com/opf/recense/releases/latest/download/install.sh
# Inspect install.sh before running it.
sudo sh install.sh
```

The installer verifies the archive checksum, installs `recense` and `recense-worker` under `/opt/recense/bin`, and starts `recense.service` with `MemoryMax=256M`, `CPUQuota=25%`, and `--runtime=none`. Pass a tag to upgrade or downgrade: `sudo sh install.sh v0.3.0`.

```sh
sudo systemctl status recense
sudo tail -f /var/log/recense/events.jsonl
```

Set `RECENSE_ENVIRONMENT`, `RECENSE_CLUSTER`, and optional `RECENSE_HOST_ID` / `RECENSE_HOST_NAME` in `/etc/recense/environment`, then restart the service. Host IDs default to `/etc/machine-id`.

For a single manual run:

```sh
sudo /opt/recense/bin/recense --once --runtime=none
```

`--once` exits nonzero if a scan, discovery, database update, or supported update check fails. Vulnerabilities themselves do not fail collection.

## Scheduling, caching, and database refresh

- **Heartbeats:** emitted every minute, including during long scans. Heartbeats prove liveness, not fresh scans.
- **Daily CVE scans:** start after startup jitter (`--jitter=15m`), then repeat 24 hours after completion (`--interval=24h`). Every daily cycle scans the host and each running container image and emits individual findings and a completion summary.
- **Weekly package snapshots:** emitted on the first successful scan of a target, then at most once every 7 days (`--inventory-interval=168h`). The schedule persists in `/var/lib/recense/inventory-snapshots.json`.
- **Advisory database:** one SQLite database per node in `--cache-dir/db`, refreshed every 24 hours with jitter (`--db-refresh-interval=24h`, `--db-jitter=15m`). Updates stage into a temporary directory, hydrate indexes, and swap atomically. A failed or interrupted refresh keeps the last valid database and reports `agent.error` plus `recense.vulnerability.db.stale=true` once the database exceeds `--db-max-age` (48 hours).
- **Image scan cache:** running pods on the same node that share a verified image digest, platform, advisory database checksum, and scanner version reuse the cached node-local result instead of re-pulling and rescanning the image. The cache is bounded to 256 MiB on disk and stores normalized findings and package records, never raw image layers.

## Send logs to SigNoz

- **VMs:** merge [deploy/otel/filelog.yaml](deploy/otel/filelog.yaml) into the OpenTelemetry Collector configuration and add `filelog/recense` to its logs pipeline.
- **Kubernetes:** parse the CRI envelope and Recense JSON body in your existing container log receiver, promoting `service.name`, `host.id`, and `host.name` to resource attributes.

Recense never requires a SigNoz token. Log transport, retries, and batching stay in your collector.

## Event model

Every record uses RFC3339 UTC `timestamp`, `recense.schema.version=3`, `service.name=recense`, `host.id`, `host.name`, `service.version`, `deployment.environment.name`, and `k8s.cluster.name`.

| Event | Purpose |
|---|---|
| `agent.heartbeat` | Agent liveness, including while a scan runs |
| `agent.error` | Collection, discovery, or database refresh errors as JSON |
| `host.inventory` | Distribution, running kernel, architecture, Ubuntu reboot marker |
| `host.updates` | Native security updates on VMs, or explicit `unsupported` status in containers |
| `container.inventory` | Running container to verified image reference and Kubernetes pod labels |
| `container.discovery_completed` | Complete container snapshot for the node, including zero containers |
| `software.inventory` | One record per discovered package, including clean packages |
| `software.inventory_completed` | Successful package snapshot and package count |
| `vulnerability.finding` | One package/advisory match with severity, fix state, fix versions, and source namespace |
| `vulnerability.scan_completed` | Successful scan with severity and fix counts, or failure without counts |
| `agent.collection_completed` | Outcome of the full collection cycle |

For current findings, select the latest **successful** `vulnerability.scan_completed` for each `(host.id, recense.target.type, recense.target.id)` and join its `vulnerability.finding` rows on `recense.scan.id`. A newer failed scan never erases the last successful result.

## Coverage and limits

- **Host coverage:** scans mounted host directories and OS package databases, including Go toolchains and embedded Go modules with binary paths. Excluded paths (`/proc`, `/sys`, `/dev`, `/run`, `/tmp`, `/var/log`, `/var/cache`, `/var/lib/docker`, `/var/lib/containerd`, `/var/lib/kubelet`, `/var/lib/recense`, `/mnt/k8s-disks`) are not covered.
- **Image coverage:** discovers running containers from Kubernetes Pod status and pulls each image by verified platform digest from the registry. Coverage ends at the published image filesystem; container writable-layer mutations and mounted volumes are out of scope. Containers without a verified repository digest report a failed scan explicitly instead of falling back to mutable tags.
- **Update checks:** in a DaemonSet (`--root=/host`), native APT/DNF update checks report `unsupported` because the agent container does not share the host package manager.
- **Credential safety:** worker stderr is discarded so registry credentials or tokens never reach logs. Errors identify the stage, target, and exit status.

## Cut a release

Run the [Release workflow](https://github.com/opf/recense/actions/workflows/release.yaml) on `main` with a tag such as `v0.3.0`:

```sh
gh workflow run release.yaml --ref main -f tag=v0.3.0
```

## Development

```sh
go test -race ./...
go vet ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
go build ./cmd/recense ./cmd/recense-worker
helm lint charts/recense
shellcheck -s sh install.sh scripts/*.sh
```

Compare candidate worker output against pinned Syft and Grype outputs with:

```sh
python3 scripts/verify-parity.py --ref-syft syft.json --ref-grype grype.json --candidate events.jsonl
```

MIT. Embedded third-party libraries and licenses are listed in [THIRD_PARTY.md](THIRD_PARTY.md).
