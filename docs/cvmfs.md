# CVMFS

The CVMFS stack is managed by `charts/mounts`.

Notebook pods mount the CVMFS PVC read-only at `/cvmfs`. Keep
`mountPropagation: HostToContainer` so repositories mounted by the CSI driver
after a notebook starts become visible in that notebook.

## Components

- CVMFS CSI driver for dynamic CVMFS PVC provisioning.
- `smarter-device-manager` for fuse device allocation.
- Optional in-cluster Squid proxy for CVMFS Stratum-1 mirrors.
- CVMFS health probe (per-node DaemonSet that exposes Prometheus mount-health metrics).

smarter-device-manager runs on every untainted node, so no node label is needed for fuse device allocation.

## Image Mirroring and Digest Pinning

`charts/mounts/values.yaml` overrides every `cvmfs-csi` container image (nodeplugin, automount, automount-reconciler, singlemount, prefetcher, and controllerplugin) to pull from our multi-arch (`linux/amd64` + `linux/arm64`) GHCR mirror `ghcr.io/scigetorg/sciget-cloud/cvmfs-csi` pinned by immutable `@sha256:` digest, and pins the `registry.k8s.io` CSI sidecars (`csi-node-driver-registrar`, `csi-provisioner`) by digest as well.

This prevents worker replacements and autoscaling from stalling in `ImagePullBackOff` when `registry.cern.ch` is slow or unavailable. Because the upstream `cvmfs-csi` Helm chart does not configure `imagePullSecrets`, the GHCR mirror package must remain **Public** (verify unauthenticated pulls before updating chart pins).

When upgrading `cvmfs-csi`:

1. Update the vendored Helm chart in `charts/mounts/vendor/cvmfs-csi` (following `charts/mounts/vendor/cvmfs-csi/UPSTREAM.md`) and `version` in `charts/mounts/Chart.yaml`.
2. Update `UPSTREAM_TAG` and `UPSTREAM_DIGEST` in `.github/workflows/cvmfs-csi-mirror.yml` and merge to `main`.
3. Run the `Mirror CVMFS CSI Image` workflow (`workflow_dispatch`) to copy the multi-arch index with preserved digests via `skopeo copy --all --preserve-digests`.
4. Verify anonymous pull of the new digest (both `linux/amd64` and `linux/arm64`), then update the digest pins in `charts/mounts/values.yaml` and `charts/mounts/tests/test_cvmfs_csi_render.py`.

> **Warning:** Never bulk-delete "untagged" versions of `sciget-cloud/cvmfs-csi` in GHCR. The `linux/amd64` and `linux/arm64` child manifests appear as untagged entries in GitHub Packages, and deleting them breaks the pinned multi-arch index.

The upstream `cvmfs-csi` Helm chart itself is vendored under `charts/mounts/vendor/cvmfs-csi` (`repository: file://./vendor/cvmfs-csi` in `charts/mounts/Chart.yaml`), so neither `helm dep up`/Argo CD manifest generation nor newly scheduled runtime pod pulls depend on `registry.cern.ch`. Existing `cvmfs-csi-nodeplugin` pods retain their previous image reference under `OnDelete` until those pods are recreated or their nodes are replaced.

## Health Probe

`charts/mounts/templates/cvmfs-probe*.yaml` defines a per-node DaemonSet (`cvmfs-probe`) that detects stale CVMFS mounts and surfaces them as a Prometheus gauge. Detection-only — no auto-recovery (see "Why detection-only" below).

Toggle: `cvmfsProbe.enabled` in `charts/mounts/values.yaml` (default `true`).

The probe consumes CVMFS via a **CVMFS CSI PVC** (`cvmfs-probe` PVC in the `mounts` namespace, against the `cvmfs` storage class) — the same mechanism user pods use. This is critical: a `hostPath` mount of `/cvmfs` would only bind-mount the underlying directory inode, missing the autofs/FUSE layers the cvmfs-csi-nodeplugin stacks on top, and would false-positive on every node.

A small Python script (`charts/mounts/templates/cvmfs-probe-configmap.yaml`) `os.listdir`'s each repo in `cvmfsProbe.repos` every 30 s and exposes on `:9100/metrics`:

- `cvmfs_mount_healthy{repo,node}` — 1 if accessible, 0 if `os.listdir` fails (e.g. ENOTCONN)
- `cvmfs_mount_last_probe_timestamp_seconds{repo,node}` — staleness check for the probe itself

A headless `Service` + `ServiceMonitor` wires every probe pod into Prometheus.

Alerts in `config/alerts.yaml`:

- `CvmfsMountStale` — gauge 0 for 2 min. Triggers the manual recovery procedure in this doc.
- `CvmfsProbeAbsent` — no metric for 10 min. The watchdog itself is down.

### Why detection-only

Auto-recovery via `umount -l` was attempted in an earlier iteration but doesn't work cleanly from a detection-mode pod: the CVMFS CSI volume gives the right *visibility* but doesn't give us the host's mount namespace, so `umount` from the probe pod is a no-op for the host's actual autofs. The reverse design — using `hostPath` + `Bidirectional` propagation for write access — was rejected because hostPath doesn't expose the autofs/FUSE stack to the probe in the first place. A working auto-recovery would need a sidecar inside the cvmfs-csi-nodeplugin pod itself (which has the right namespace), but that requires forking the upstream chart. Recovery is manual for now.

### Manual recovery procedure

When `CvmfsMountStale` fires for `repo=<repo>` on `node=<node>`:

```bash
NODE=<node>; REPO=<repo>
PLUGIN=$(kubectl -n mounts get pod -l app=cvmfs-csi,component=nodeplugin \
           --field-selector spec.nodeName=$NODE -o jsonpath='{.items[0].metadata.name}')
kubectl -n mounts exec "$PLUGIN" -c automount -- umount -l /cvmfs/$REPO
# autofs re-triggers on next access; verify:
kubectl -n mounts exec "$PLUGIN" -c automount -- ls /cvmfs/$REPO
```

This typically happens after a `cvmfs-csi-nodeplugin` rolling restart kills the cvmfs2 daemon backing the FUSE while the kernel mount entry survives.

## Squid Proxy

The optional CVMFS Squid proxy is toggled by:

```yaml
cvmfsProxy: true
```

Location:

```text
config/config.yaml
```

The proxy runs as a single-replica `cvmfs-squid` Deployment in the `mounts` namespace. It is backed by a PVC, default `60Gi`, using the Cinder `standard` storage class.

play-australia enables this cache on the microscopy cluster. Its
`cvmfsSquid` settings in `config/server.yaml` pin the proxy image and allow
clients from the Magnum pod network (`172.16.0.0/13`) and node subnet
(`10.0.0.0/24`). These settings pass through `charts/apps/templates/mounts.yml`
to `charts/mounts` without changing other environments' defaults. The
`cvmfsProxy` toggle controls both the Deployment and the client proxy setting;
`cvmfsSquid` supplies optional sizing, image, and access-list overrides.

Verify the cluster's pod CIDR and node subnet before setting `clientCidrs`.
The chart's legacy k3s CIDRs do not match microscopy. Keep the cache on Cinder;
node-local CVMFS caches remain disposable when Magnum replaces workers.
The Squid pod selects the stable `default-worker` Magnum node group so the
cache does not keep an autoscaled notebook worker running.

All CVMFS clients set:

```text
CVMFS_HTTP_PROXY="http://cvmfs-squid.mounts.svc.cluster.local:3128;DIRECT"
```

The `;DIRECT` fallback means CVMFS clients can fetch directly from WAN mirrors if Squid is unavailable.

Use a semicolon before `DIRECT` to put it in a backup group. A pipe puts Squid
and direct access in one load-balancing group and can bypass the cache. See
[CernVM-FS proxy lists](https://cvmfs.readthedocs.io/en/2.14/cpt-configure/#proxy-lists).

## Historical Trace Parser

The repository no longer deploys the experimental CVMFS trace-parser resources.
That stack was previously kept at `0` replicas and depended on ad hoc in-cluster
`kubectl exec` access plus a custom parser/Telegraf bridge. It is now
documented-only until there is a concrete plan to revive it.

If the idea is revisited, the old design constraints still matter:

- It scraped CVMFS trace buffers from the `cvmfs-csi` nodeplugin rather than from user pods.
- It required exec access into the nodeplugin pod and an auxiliary Telegraf sidecar to expose Prometheus metrics.
- It was never promoted to a supported operational component, so any revival should start from a fresh design review rather than reintroducing the old manifests as-is.

## StoreID Cache Key Collapse

Squid uses StoreID to collapse upstream mirror hostnames into one cache key:

```text
/usr/lib/squid/storeid_file_rewrite
/etc/squid/storeid.conf
^https?://[^/]+/cvmfs/(.*)$ -> http://cvmfs-canonical.local/cvmfs/$1
```

CVMFS data paths under `/cvmfs/<repo>/data/<sha1>` are content-addressed, and signed manifests are repo-canonical. The same path on different mirrors is expected to be byte-identical.

The Squid ACL restricts by source CIDR using `squid.clientCidrs`. Destination allow-listing is intentionally not used because CVMFS clients also fetch from `cvmfs-config.cern.ch` bootstrap mirrors, and that mirror list shifts. The proxy is internal-only as a ClusterIP service.

Per-node local CVMFS caches remain unchanged. Squid only deduplicates WAN-side fetches.

## Proxy Toggle Rollout

The desired proxy setting is written to both `default.local` and the Neurodesk
repository configuration. The upstream chart mounts `default.local` with
`subPath`, so it does not update in existing pods. The repository configuration
is mounted as a whole directory and receives ConfigMap updates. That per-repo
setting makes proxy changes persistent without restarting an active FUSE mount.

After changing `cvmfsProxy`, wait until every nodeplugin's
`/etc/cvmfs/config.d/neurodesk.ardc.edu.au.conf` contains the desired proxy.
Check the effective value with `cvmfs_config showconfig -s neurodesk.ardc.edu.au`.
Then update each running client:

```bash
kubectl -n mounts exec <nodeplugin-pod> -c automount -- \
  cvmfs_talk -i neurodesk.ardc.edu.au proxy set \
  'http://cvmfs-squid.mounts.svc.cluster.local:3128;DIRECT'
kubectl -n mounts exec <nodeplugin-pod> -c automount -- \
  cvmfs_talk -i neurodesk.ardc.edu.au proxy info
```

Use `proxy set DIRECT` when disabling Squid. New nodeplugin pods read the
updated ConfigMaps at startup. Do not restart a nodeplugin just to change the
proxy while notebooks are using its mounts.

Other changes to `default.local` can still require replacing nodeplugin pods.
The DaemonSet uses `OnDelete`. Roll idle nodes one at a time and verify access
through their CSI-backed probes before continuing. A restarted nodeplugin can
leave a stale FUSE mount even after the pod becomes ready. If a repository
returns `Transport endpoint not connected`, follow the manual recovery
procedure above and verify the CSI-backed mount before continuing.

## Verify Proxy Traffic

```bash
kubectl -n mounts logs -f -l app=cvmfs-squid -c log-tail
```

Look for `TCP_MISS` on first fetch, then `TCP_HIT` or `TCP_REFRESH_UNMODIFIED` on later reads.

For deeper cache inspection commands and example metrics, see `docs/cvmfs-cache-stats.md`.
