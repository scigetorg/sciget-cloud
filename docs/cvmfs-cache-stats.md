# CVMFS Cache Statistics

There are **three layers of cache** in the CVMFS stack on this cluster, and each is monitored differently. This doc shows how to inspect each one and what the numbers mean.

| Layer | Where it lives | Hit-time | Probed by |
|---|---|---|---|
| **Per-node CVMFS local cache** | `/var/lib/cvmfs.csi.cern.ch/cache` (hostPath, 40 GB per node) | ~µs (page cache) | `cvmfs_talk` inside the cvmfs-csi-nodeplugin pod |
| **In-cluster Squid proxy** | `cvmfs-squid` pod, 60 GB Cinder PVC, `mounts` namespace | ~1 ms (LAN) | Squid access log + Prometheus mgr API |
| **Upstream Stratum-1 mirrors** | `s1nikhef-cvmfs.openhtc.io`, `cvmfs-frankfurt.neurodesk.org`, `cvmfs-geoproximity.neurodesk.org` | ~20–50 ms (WAN, geo-routed) | n/a (just the downstream of squid) |

A read for any path under `/cvmfs/...` walks down: local cache → Squid → Stratum-1. Each layer caches what passes through it.

---

## Connect to the cluster first

```bash
lsof -ti:6443 | xargs kill -9
ssh -f -N -L 6443:localhost:6443 ubuntu@staging.example.org
export KUBECONFIG=~/.kube/staging.example.org
kubectl get nodes
```

All commands below assume `KUBECONFIG` is exported.

---

## 1. Squid cache stats

### Result-code tally and bytes served

The Squid access log is streamed to stdout by a `log-tail` sidecar in the squid pod. Tally result codes from the most recent N lines:

```bash
kubectl -n mounts logs -l app=cvmfs-squid -c log-tail --tail=200000 \
  | awk '$1 ~ /^[0-9]+\./ {n[$4]++; b[$4]+=$5} END {
      for (k in n) printf "%-25s %8d req  %12.2f MB\n", k, n[k], b[k]/1024/1024
    }'
```

Sample output:

```
TCP_HIT/200                   1164 req       1019.35 MB
TCP_MISS/200                  3879 req        562.06 MB
TCP_MEM_HIT/200               5042 req         76.56 MB
TCP_REFRESH_MODIFIED/200        32 req          0.04 MB
TCP_DENIED/403                   1 req          0.00 MB
NONE_NONE/000                  273 req          0.00 MB
```

What the codes mean:

| Code | Meaning | Implication |
|---|---|---|
| `TCP_HIT` | Disk cache hit | Cluster-share working — saved a WAN round trip |
| `TCP_MEM_HIT` | RAM cache hit | Same, even faster |
| `TCP_MISS` | Cache miss → fetched from upstream Stratum-1 | First node to touch this blob |
| `TCP_REFRESH_MODIFIED` | Revalidated `.cvmfspublished` against upstream | Normal — happens on every CVMFS catalog reload |
| `TCP_DENIED` | ACL rejected | Unexpected — investigate (only the `Clients` src ACL should reject anything) |
| `NONE_NONE/000` | TCP-only connection (no HTTP) | Kubelet readiness probe noise — ignore |

A **HIT-rate above ~30%** means Squid is paying for itself. Below ~10% on a multi-node cluster usually means only one node is driving traffic (no cross-node sharing) or the working set exceeds Squid's `cache_dir` size.

### On-disk cache footprint

```bash
kubectl -n mounts exec deploy/cvmfs-squid -c squid -- bash -c '
  du -sh /var/spool/squid
  df -h /var/spool/squid | tail -1'
```

```
901M    /var/spool/squid
/dev/vdb               59G  901M   58G   2% /var/spool/squid
```

Cache size is bounded by `cache_dir aufs /var/spool/squid <MB> 16 256` in `charts/mounts/templates/squid-configmap.yaml` — currently **50 000 MB**. The PVC is sized to give that headroom (default 60 Gi via `squid.cacheSize`).

### Cross-mirror dedupe sanity check

This proves StoreID is collapsing all upstream mirror hostnames to one cache key. Pick any blob already in cache, then request it via a **different** upstream mirror — the second request should be `TCP_HIT`:

```bash
KNOWN_BLOB="data/3a/4d5717f2f7d3366f53177298f8b13068c9f7d3"  # any existing blob
NODE_A=$(kubectl -n mounts get pod -l app=cvmfs-csi,component=nodeplugin -o jsonpath='{.items[0].metadata.name}')
NODE_B=$(kubectl -n mounts get pod -l app=cvmfs-csi,component=nodeplugin -o jsonpath='{.items[3].metadata.name}')

# Warm via mirror A
kubectl -n mounts exec "$NODE_A" -c automount -- curl -s -o /dev/null \
  -x http://cvmfs-squid.mounts.svc.cluster.local:3128 \
  "http://s1nikhef-cvmfs.openhtc.io/cvmfs/neurodesk.ardc.edu.au/$KNOWN_BLOB"

# Same blob via mirror B
kubectl -n mounts exec "$NODE_B" -c automount -- curl -s -o /dev/null -w 'HTTP %{http_code} %{time_total}s\n' \
  -x http://cvmfs-squid.mounts.svc.cluster.local:3128 \
  "http://cvmfs-frankfurt.neurodesk.org/cvmfs/neurodesk.ardc.edu.au/$KNOWN_BLOB"

# Look at the squid log for the second request — should be TCP_(MEM_)HIT, HIER_NONE/-
sleep 2
kubectl -n mounts logs -l app=cvmfs-squid -c log-tail --tail=20 \
  | grep "$(echo $KNOWN_BLOB | cut -d/ -f3)"
```

If the second request is `TCP_MISS` instead, StoreID is misconfigured — see the troubleshooting note at the bottom of [charts/mounts/templates/squid-configmap.yaml](../charts/mounts/templates/squid-configmap.yaml) about needing a literal tab between regex and replacement.

### Live tail

While testing or during an incident:

```bash
kubectl -n mounts logs -f -l app=cvmfs-squid -c log-tail \
  | grep --line-buffered -E "TCP_(HIT|MEM_HIT|MISS|DENIED)"
```

---

## 2. Per-node CVMFS local cache stats

Each cvmfs-csi-nodeplugin pod has an `automount` container with `cvmfs_talk` available. Stats are per-mount and per-node.

### Cache utilization across all nodes

```bash
for pod in $(kubectl -n mounts get pod -l app=cvmfs-csi,component=nodeplugin --no-headers -o custom-columns=:.metadata.name); do
  node=$(kubectl -n mounts get pod "$pod" -o jsonpath='{.spec.nodeName}')
  echo "--- $node ---"
  kubectl -n mounts exec "$pod" -c automount -- bash -c '
    cvmfs_talk -i neurodesk.ardc.edu.au cache size 2>/dev/null
    du -sh /cvmfs-localcache 2>/dev/null
  '
done
```

If `cvmfs_talk -i <repo> cache size` errors, the repo isn't mounted on that node yet (no user pod has touched it).

### Hit/miss counters on a busy node

```bash
POD=mounts-cvmfs-csi-nodeplugin-XXXXX  # pick one with traffic
kubectl -n mounts exec "$POD" -c automount -- bash -c '
  cvmfs_talk -i neurodesk.ardc.edu.au internal affairs 2>/dev/null \
    | grep -E "^(cvmfs\.n_fs_(open|read|dir_open)|fetch\.n_downloads|download\.sz_(transferred_bytes|transfer_time)|inode_cache\.n_(hit|miss)|path_cache\.n_(hit|miss))\b"'
```

Sample output (worker-010, ~30 min after pod start, real users):

```
cvmfs.n_fs_dir_open|7439|Overall number of directory open operations
cvmfs.n_fs_open|44761|Overall number of file open operations
cvmfs.n_fs_read|1074|Number of files read
download.sz_transfer_time|228328|Transfer time (milliseconds)
download.sz_transferred_bytes|878326111|Number of transferred bytes
fetch.n_downloads|6019|overall number of downloaded files (incl. catalogs, chunks)
inode_cache.n_hit|82343|Number of hits
inode_cache.n_miss|10572|Number of misses
path_cache.n_hit|153563|Number of hits
path_cache.n_miss|8895|Number of misses
```

Computing useful ratios:

- **Inode-cache hit rate** = `n_hit / (n_hit + n_miss)` = 82343 / 92915 = **88.6%** (in-RAM metadata)
- **Path-cache hit rate** = 153563 / 162458 = **94.5%** (in-RAM metadata)
- **Content-cache effectiveness** = `1 - n_downloads / n_fs_open` = 1 − 6019 / 44761 = **86.5%** of file opens served from local 2.2 GB cache without a network fetch

`fetch.n_downloads` is the number of times CVMFS had to ask the network (i.e. Squid → upstream) for a file object. The local cache absorbs most reads; Squid then absorbs most of what gets through; only the residual hits the WAN.

### Why the per-node cache matters even with Squid

The local cache absorbs ~85% of file opens at µs latency (kernel page cache). Removing it would push that ~85% onto Squid at ~1 ms each — a ~1000× latency penalty for a chatty workload like `module load fsl`. See [cvmfs.md](cvmfs.md) and [storage.md](storage.md) for the related architecture notes.

---

## 3. CVMFS health probe (cvmfs-probe DaemonSet)

Per-node DaemonSet that `os.listdir`'s each repo every 30 s through a **CVMFS CSI volume mount** (the same way user pods see `/cvmfs`) and exposes a Prometheus gauge on `:9100/metrics`. Detection-only — recovery is manual (see [docs/cvmfs.md](cvmfs.md#manual-recovery-procedure)).

### Sample one node's metrics directly

The python:3-alpine image lacks `wget` and `curl`; use Python's `urllib.request`:

```bash
ANY=$(kubectl -n mounts get pod -l app=cvmfs-probe -o jsonpath='{.items[0].metadata.name}')
kubectl -n mounts exec "$ANY" -- python3 -c \
  "import urllib.request; print(urllib.request.urlopen('http://localhost:9100/metrics').read().decode())"
```

```
cvmfs_mount_healthy{repo="neurodesk.ardc.edu.au",node="neurocloud-worker-012"} 1
cvmfs_mount_last_probe_timestamp_seconds{repo="...",node="..."} 1776363061.123
```

### Cluster-wide via Prometheus / Grafana

The headless Service + ServiceMonitor wires every probe pod into Prometheus. Useful PromQL:

| Question | Query |
|---|---|
| Are all nodes healthy right now? | `cvmfs_mount_healthy` (any 0 = trouble) |
| Nodes with no recent probe (probe pod down) | `time() - cvmfs_mount_last_probe_timestamp_seconds > 120` |

### Tail probe logs

```bash
kubectl -n mounts logs -f -l app=cvmfs-probe --tail=10
```

Healthy probes are silent; you'll see `probe: FAIL /cvmfs/<repo> errno=...` lines on detection.

### Alerts already wired up

Defined in [config/alerts.yaml](../config/alerts.yaml):

- **`CvmfsMountStale`** — gauge 0 for 2 min. Triggers the manual recovery procedure in [docs/cvmfs.md](cvmfs.md#manual-recovery-procedure).
- **`CvmfsProbeAbsent`** — no metric for 10 min. The watchdog itself is down.

---

## 4. Container usage from the Squid log

The `usage-stats` sidecar in the `cvmfs-squid` pod reads the Squid access log
and exports per-container counters on `:9100/metrics`. It is enabled by
`cvmfsSquid.usageStats.enabled` in `config/server.yaml`. The code is in
`charts/mounts/files/cvmfs_usage.py`.

Each Neurodesk container directory `/containers/<name>` has its own nested
catalog. The sidecar reads the catalog hashes from the first Stratum-1 in
`cvmfsServer` and counts each successful (HTTP 200) Squid fetch of a container
catalog. It looks up the hashes again when an unknown hash appears (at most
every 5 minutes) and every hour. It keeps old hashes, so republished
containers still count. Mirrors can be ahead of that Stratum-1, so an unknown
hash waits up to 6 hours for a match before it counts as unresolved. Every
known container is exported at zero, so `increase()` sees a first fetch. The
container counters appear only after the first successful lookup.

| Metric | Meaning |
|---|---|
| `cvmfs_container_catalog_fetches_total{repo,container}` | Catalog fetches of `/containers/<container>` since the Squid pod started |
| `cvmfs_container_catalog_unresolved_total{repo}` | Catalog fetches whose hash matched no catalog path |
| `cvmfs_container_catalog_lookup_timestamp_seconds{repo}` | Time of the last successful hash lookup |

Limits:

- A fetch is the first touch of a container on a node, not a launch. The
  per-node CVMFS cache absorbs every later use on that node until it evicts
  the catalog. Listing or opening any file in the container directory also
  counts.
- There is no user attribution.
- Fetches that a client makes `DIRECT`, because Squid was down, are missing.
- The counters start at zero when the Squid pod restarts. When only the
  sidecar restarts, it counts the whole log again before it serves metrics,
  so the totals continue.
- After a sidecar restart, catalogs replaced before the restart count as
  unresolved.

Prometheus and the long-retention `jupyter-analytics` Prometheus (job
`cvmfs-container-usage`, 15 min interval) both scrape it. Useful PromQL:

| Question | Query |
|---|---|
| Fetches per container over 30 days | `sum by (container) (increase(cvmfs_container_catalog_fetches_total[30d]))` |
| Top 20 containers this year (`jupyter-analytics`) | `topk(20, sum by (container) (increase(cvmfs_container_catalog_fetches_total[365d])))` |
| Lookup broken | `time() - cvmfs_container_catalog_lookup_timestamp_seconds > 7200` |

---

## Bottom line: what to look at when

| Symptom | First place to look |
|---|---|
| One user reports "Transport endpoint not connected" | `cvmfs_mount_healthy` (which node?) → run manual recovery in [docs/cvmfs.md](cvmfs.md#manual-recovery-procedure) |
| Slow first-load of containers/modules | Squid access log: lots of `TCP_MISS`? Upstream might be slow or working set is too big for Squid cache |
| Hot containers feel slow on second use | Per-node `cvmfs_talk internal affairs` — local cache may be evicting (check `cvmfsQuotaLimit`) |
| Suspicion that the squid proxy isn't really being used | Per-node nodeplugin: `grep PROXY /etc/cvmfs/default.local` → should show `http://cvmfs-squid...:3128|DIRECT`, not bare `DIRECT` |
| Suspicion that StoreID isn't deduping | Run the cross-mirror dedupe test in §1 |
