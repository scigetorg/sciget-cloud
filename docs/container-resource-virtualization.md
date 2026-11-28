# Container Resource Virtualization (LXCFS)

Kubernetes enforces container CPU and memory limits via cgroups (`/sys/fs/cgroup/cpu.max` and `/sys/fs/cgroup/memory.max`), but Linux `/proc` and `/sys` files still report the underlying worker VM's hardware totals by default. On large shared worker nodes (for example 32 vCPUs / 128 GiB RAM), a notebook pod with a 4 CPU / 16 GB limit still exposes:

- `/sys/devices/system/cpu/online` -> `0-31` (`os.cpu_count()` = 32)
- `/proc/cpuinfo` -> 32 processors
- `/proc/stat` -> 32 CPUs
- `/proc/meminfo` -> ~125 GiB `MemTotal` (`psutil.virtual_memory().total` = 125 GiB)

Neuroimaging pipelines such as `mriqc`, `fmriprep`, `qsiprep`, and Nipype `MultiProc` auto-size worker pools and memory budgets from `os.cpu_count()` and `/proc/meminfo`. Without virtualization, a default `mriqc` run inside a 4 CPU / 16 GB pod spawns 32 worker processes assuming 125 GiB RAM and immediately triggers a cgroup OOM kill.

## Architecture

1. **Prebuilt immutable LXCFS 6.0.6 image** (`images/lxcfs/Dockerfile`, published to `ghcr.io/neurodesk/neurocloud/lxcfs` by `.github/workflows/lxcfs-image.yml`):
   - Compiles LXCFS 6.0.6 LTS from its SHA256-verified upstream release tarball (includes the upstream cgroup v2 `/proc/stat` CPU-count fix `lxc/lxcfs#687`).
   - Starts offline with zero runtime `apt-get` calls so freshly autoscaled nodes and cached restarts never block on external package mirrors.
2. **`charts/mounts/templates/lxcfs.yml`** deploys an opt-in `lxcfs` DaemonSet in the `mounts` namespace when `lxcfs.enabled: true`:
   - Runs `nsenter --cgroup=/proc/1/ns/cgroup -- /usr/bin/lxcfs -f --enable-cfs /var/lib/neurocloud-lxcfs/mnt` so LXCFS resolves pod cgroups from the host's root cgroup hierarchy (instead of the DaemonSet container's private cgroup namespace) and applies CFS CPU quotas (`cpu.max`) to `/proc/cpuinfo`, `/proc/stat`, and `/sys/devices/system/cpu/online`.
   - Mounts the stable host parent directory (`/var/lib/neurocloud-lxcfs`, `DirectoryOrCreate`, `mountPropagation: Bidirectional`) and places the FUSE endpoint beneath it (`/var/lib/neurocloud-lxcfs/mnt`). A stale FUSE mount after an unclean exit therefore never blocks kubelet's `DirectoryOrCreate` stat check before the replacement container can run `umount -l`.
   - Uses `readOnly: true` on `/sys/fs/cgroup`, `automountServiceAccountToken: false`, `updateStrategy: type: OnDelete`, and `priorityClassName: system-node-critical`.
   - Intentionally omits a `livenessProbe` so transient load never triggers an automatic daemon restart that would disconnect FUSE mounts (`ENOTCONN`) across active notebook pods. Health is surfaced via `readinessProbe` (reading and verifying `fuse.lxcfs` plus all four mounted files) and the `LxcfsDaemonUnavailable` Prometheus alert.
3. **`charts/jupyter/values.yaml` (`hub.extraConfig["lxcfs.py"]`)** injects read-only `hostPath` (`type: File`) bind mounts into newly spawned single-user pods only when `cvmfsServer` is configured and both `lxcfs.enabled: true` and `lxcfs.mountInNotebooks: true`:
   - `/proc/meminfo`
   - `/proc/cpuinfo`
   - `/proc/stat`
   - `/sys/devices/system/cpu/online`

Default Neurodesktop Apptainer/Singularity tool invocations (`neurodesk_container exec`, which do not create a new PID namespace) inherit `/proc` and `/sys` submounts recursively, so tools inside CVMFS `.simg` images see the pod's cgroup CPU and memory limits. Invocations that explicitly request a new PID namespace (`--pid`) mount a fresh `/proc` and will not inherit `/proc/*` bind mounts.

## Configuration & Staged Rollout / Rollback

Configure in `config/config.yaml` (and its `charts/apps/config/` mirror):

```yaml
lxcfs:
  enabled: true
  mountInNotebooks: true
  # Single-node clusters or clusters where control plane also runs notebooks:
  nodeSelector: {}
  # Multi-node clusters with separate CPU and GPU worker pools:
  # affinity:
  #   nodeAffinity:
  #     requiredDuringSchedulingIgnoredDuringExecution:
  #       nodeSelectorTerms:
  #       - matchExpressions:
  #         - key: node-type
  #           operator: In
  #           values: [worker, gpu-worker]
```

### Safe Rollout

1. Enable only the DaemonSet first (`lxcfs.enabled: true`, `lxcfs.mountInNotebooks: false`).
2. Verify `mounts/lxcfs` pods are `1/1 Ready` on every eligible notebook node (including newly autoscaled CPU and GPU workers if GPU profiles are enabled; `LxcfsDaemonUnavailable` only tracks nodes matched by the DaemonSet's placement rules).
3. Enable `lxcfs.mountInNotebooks: true` so newly spawned notebooks mount the virtualized files.

### Safe Disable / Rollback

1. Set `lxcfs.mountInNotebooks: false` while keeping `lxcfs.enabled: true`.
2. Verify the updated `jupyter` Hub pod is active and serving spawns before counting down remaining LXCFS-backed notebook pods.
3. Wait for all existing LXCFS-backed notebook pods to stop or restart.
4. Set `lxcfs.enabled: false` to prune the DaemonSet.

## Operational Safety & Recovery

- **Keep `updateStrategy: OnDelete`** and **no `livenessProbe`** on the `lxcfs` DaemonSet. Replacing a running `lxcfs` pod drops the host FUSE mount and turns existing notebook pod bind mounts into `ENOTCONN` (`Transport endpoint is not connected`) until those notebook pods restart.
- **Unhealthy node recovery**: If `LxcfsDaemonUnavailable` fires, cordon the affected node (`kubectl cordon <node>`), drain or wait for active notebooks on that node to finish, delete the unhealthy `mounts/lxcfs` pod so the DaemonSet recreates it cleanly, verify `1/1 Ready`, then uncordon.
- **Keep `hostPath.type: File`** on single-user pod mounts so kubelet waits for LXCFS readiness on freshly booted/autoscaled nodes rather than creating empty placeholder files over `/proc` or `/sys`.
- **Existing running notebook pods** do not receive the new mounts until their next server restart.
