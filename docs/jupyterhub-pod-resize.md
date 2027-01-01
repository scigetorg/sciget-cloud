# JupyterHub Live Pod Resource Resizing (`podResize`)

Opt-in in-place CPU and memory resizing for running single-user notebook pods,
powered by Kubernetes In-Place Pod Vertical Scaling (`pods/resize`, GA in
Kubernetes 1.35+).

## Overview

When `podResize.enabled: true` is configured, users can resize their own
running notebook pods from `/hub/home` between compatible, authorized resource
profiles without stopping the pod or losing running kernels. Administrators
and cohort instructors with `servers!group=...` scope can also resize other
users' servers via the Hub REST API (always capped by the server owner's
current entitlement).

### What Can and Cannot Change In-Place (v1)

| Change | In-place? | Notes |
| --- | --- | --- |
| CPU requests (`guarantees`) & limits | Yes (up or down) | Must remain positive with `request <= limit` |
| Memory requests (`guarantees`) & limits | Yes (equal or higher only) | Memory reduction requires a restart in v1 to avoid `/dev/shm` / working-set OOM races |
| Extended resources (`nvidia.com/gpu`, `smarter-devices/fuse`, etc.) | No (restart required) | Requests and limits must match identically |
| `ephemeral-storage` | No (restart required) | Effective request and limit must match identically; operators who want live resize across profiles should set equal `ephemeral-storage` limits |
| QoS class (`Burstable` vs `Guaranteed`) | No (restart required) | Must remain identical across all containers and init containers |
| `nodeSelector`, `tolerations`, profile `affinity`, `extra_container_config` | No (restart required) | Checked via a spawn-time static profile fingerprint (excluding the image reference itself so routine image tag bumps do not break running pods) |

## Configuration

`podResize` is disabled by default (`podResize.enabled: false`). Enabling it
requires:

1. **Kubernetes ≥ 1.35** (enforced at Helm render time via
   `.Capabilities.KubeVersion`).
2. **`jupyter.userScheduler.enabled: false`** in `server.yaml`. Z2JH `4.4.5`
   ships a bundled Kubernetes `v1.30.14` `user-scheduler` which predates
   resize-aware scheduling and falls outside Kubernetes version-skew policy on
   v1.37+ clusters. Disabling it delegates scheduling to the cluster's native
   `kube-scheduler`.

Example configuration:

```yaml
# config.yaml
podResize:
  enabled: true
```

```yaml
# server.yaml
jupyter:
  userScheduler:
    enabled: false
```

`charts/tre` is unaffected and remains sealed.

## Operational Behavior & Caveats

- **Single-node capacity ceiling:** In-place resizing runs strictly on the node
  where the pod is already scheduled. Kubernetes cannot live-migrate a running
  pod, and Cluster Autoscaler will not provision a new node for a `Deferred`
  resize. When a node is full, the UI displays `Deferred` or `Infeasible` and
  offers **Cancel** (to release the pending reservation) or **Stop & Restart**
  (to respawn onto a node with capacity or trigger autoscaling).
- **LXCFS virtualization:** When `lxcfs.enabled` and `lxcfs.mountInNotebooks`
  are active, `/proc/meminfo`, `/proc/cpuinfo`, `/proc/stat`, and
  `/sys/devices/system/cpu/online` immediately reflect the updated cgroup v2
  `cpu.max` and `memory.max` on new reads.
- **Already-running processes & `/dev/shm`:** Long-lived processes (active
  kernels, Dask pools, JVMs) retain their startup thread/heap sizing until that
  kernel or application restarts inside the pod. For memory-backed `emptyDir`
  (`/dev/shm`) on Kubernetes 1.37:
  - When every container and init container in the pod sets a memory limit,
    kubelet sizes `/dev/shm` to the pod's startup memory limit and does not
    automatically remount it on resize (automatic tmpfs resizing is alpha/off);
    restart the server if workloads such as PyTorch DataLoaders need more
    `/dev/shm`.
  - When an init container (such as Z2JH's `block-cloud-metadata`) omits a
    memory limit, `/dev/shm` mounts at host size while remaining constrained by
    the container's cgroup `memory.max`, so usable shared memory scales
    automatically with the resized memory limit.
- **Pre-existing pods:** Pods spawned before `podResize` state capture (or
  scheduled by the legacy `user-scheduler`) show resize as unavailable until
  their next normal server start.
- **Next-spawn preference:** Resizing a running server does not mutate
  `user_options`; the next fresh start still defaults to the user's chosen
  profile unless changed on the spawn page.

## Security, Authorization & RBAC

- **Minimal RBAC:** `charts/jupyter/templates/pod-resize-rbac.yml` creates a
  namespaced `Role` and `RoleBinding` granting the Hub ServiceAccount only
  `patch` on `pods/resize` in the `jupyter` namespace.
- **Fail-closed profile entitlement:** Every `POST` re-resolves the server
  owner's `allowedGroups` (via `profile_access.py`, reconciling
  `teaching_cohorts` memberships) and account approval status (via
  `user_approval.py`). Even when invoked by an administrator or cohort
  instructor (`servers!group=...`), the target profile is strictly capped by
  the server owner's current entitlement.
- **No arbitrary resource injection:** Clients submit only a profile slug and
  expected `pod_uid`; the Hub constructs the strategic merge patch targeting
  only `cpu` and `memory` on the `notebook` container, validates the proposed
  pod copy against the profile envelope (including init containers and native
  sidecars), and sends `metadata.uid` + `metadata.resourceVersion` preconditions.
- **Guarded cancel:** Cancelling a `Deferred` or `Infeasible` resize requires
  `PodResizePending=True` with matching `observedGeneration`, no active
  `PodResizeInProgress`, matching `pod_uid` and desired spec,
  `allocatedResources == prev.requests`, and `resources == prev`. Because
  Kubernetes's memory-decrease guard is best-effort if kubelet actuation races
  a cancel, the UI surfaces an inline warning on deferred memory cancellations.

## REST API

Authenticated and XSRF-protected endpoints registered on the Hub:

- `GET /hub/api/users/{user_name}/server/resources` (`read:servers`)
- `POST /hub/api/users/{user_name}/server/resources` (`servers`)
- `GET /hub/api/users/{user_name}/servers/{server_name}/resources` (`read:servers`)
- `POST /hub/api/users/{user_name}/servers/{server_name}/resources` (`servers`)

`POST` accepts strict JSON:

```json
{"action": "resize", "profile": "medium", "pod_uid": "..."}
```

or:

```json
{"action": "cancel", "pod_uid": "..."}
```

## Metrics & Audit Logging

- Prometheus counter:
  `neurocloud_jupyterhub_pod_resize_requests_total{namespace,result}`
- Structured Hub audit log lines (`pod_resize_audit`) recording `action`,
  `result`, `actor`, `owner`, `server`, `pod_uid`, `from`, `to`, `prev`, and
  `target` for both accepted and rejected `POST` requests (with security and
  entitlement denials such as `unauthorized`, `not_approved`,
  `envelope_denied`, `pod_replaced`, and `cluster_denied` logged at `WARNING`,
  and untrusted request tokens sanitized against log injection).
- Startup visibility: `pod_resize enabled` and incompatible profile-pair
  diagnostics are logged during `JupyterHub.init_spawners` once Hub logging is
  initialized to `INFO`.
