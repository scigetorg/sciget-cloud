# Microscopy VRE Platform Enhancements

This document describes the opt-in JupyterHub platform capabilities in
`sciget-cloud` that support multi-group microscopy teaching, shared project
datasets, group-gated compute profiles, and external data-portal wiring while
preserving fail-closed defaults.

## 1. Teaching Cohorts & Scoped Instructor RBAC

Opt-in `teachingCohorts` lets operators grant instructors scoped access to a
specific class cohort's student servers **without** enabling global
`JupyterHub.admin_access` (which always stays `false`).

```yaml
teachingCohorts:
  enabled: true
  reconcileIntervalSeconds: 300
  stopServersOnRevocation: true
  cohorts:
    - name: micro-2026
      instructors: [prof-alice]
      students: [student-1, student-2]
      expiresAt: "2026-12-31T23:59:59Z"
      allowAdminServers: false
```

- Each cohort creates two managed groups (`cohort-<name>-instructors` and
  `cohort-<name>-students`) and one role (`cohort-<name>-instructor`).
- Instructors receive **only** `admin-ui`,
  `list:users!group=cohort-<name>-students`,
  `servers!group=cohort-<name>-students`, and
  `access:servers!group=cohort-<name>-students` (plus
  `admin:servers!group=cohort-<name>-students` only when
  `allowAdminServers: true`). Global admin, `admin:users`, `groups`, and
  `tokens` are never granted.
- Because JupyterHub's `load_groups` is additive-only and pre-creates user
  rows before `user_approval` grandfathering, `teaching_cohorts.py` does not
  populate cohort usernames via `load_groups`. Instead, it tags managed groups
  with `properties = {"managed_by": "sciget-teaching-cohorts", "cohort": <name>}`
  and runs fail-closed reconciliation before `JupyterHub.start` serves requests
  and periodically on `reconcileIntervalSeconds` (must be `> 0`). Existing
  unmanaged groups or groups carrying unexpected role bindings fail closed.
- Configured usernames are normalized via the Hub authenticator; blocked
  (`authenticator.blocked_users`) and banned `user_approval` (`approval_users`)
  accounts are excluded on every pass. Cohort reconciliation never creates
  synthetic `orm.User` rows: memberships are reconciled for existing Hub users
  and synced on login/spawn (`post_auth_hook` / `pre_spawn_hook`).
- Even when `teachingCohorts.enabled` is switched back to `false`, a startup
  cleanup pass empties persisted `managed_by == "sciget-teaching-cohorts"`
  groups, clears their roles, revokes user credentials, and stops affected
  servers.
- When `expiresAt` passes, **both** the instructor and student groups are
  emptied (preventing student GPU/workspace entitlements from outliving expiry)
  and the cohort role is cleared. Removing a cohort from config similarly
  empties its persisted managed groups and revokes its role. Revoked users have
  cookies rotated and tokens/OAuth codes deleted immediately, and active or
  pending servers are stopped with failed stops retained in a retry queue until
  stopping succeeds.

## 2. Group-Scoped Shared Project Workspaces

Opt-in `sharedWorkspaces` attaches pre-created operator PVCs to notebook pods
strictly under `/shared/<slug>` based on server-side JupyterHub group
membership.

```yaml
sharedWorkspaces:
  enabled: true
  workspaces:
    - name: project-alpha
      claimName: shared-project-alpha
      mountPath: /shared/project-alpha
      allowedGroups: [project-alpha-members]
      readOnly: true
      onlyForImages: []
```

### Security & Validation Rules

- **Fail-closed defaults:** `sharedWorkspaces.enabled` is `false` by default,
  and each workspace's `readOnly` defaults to `true`.
- **Server-side group check:** At pod creation time, the Hub resolves the
  user's group membership directly from JupyterHub (`orm_user.groups`). If
  group lookup fails or the user is not in `allowedGroups`, the PVC is **not**
  mounted.
- **Strict mount paths:** `mountPath` must match
  `^/shared/[a-z0-9][a-z0-9-]*(/[a-z0-9][a-z0-9._-]*)*$`. Path traversal
  (`..`, `.`, `//`), reserved paths (`/home`, `/etc`, `/opt`, etc.), duplicate
  mount paths, and `subPath` are rejected.
- **Non-empty `allowedGroups`:** Every workspace must specify at least one
  trusted JupyterHub group.
- **Protected PVC blocklist:** System and user-home PVC claims (`hub-db-dir`,
  `hub-db-backup`, `cvmfs`, `home-nfs`, and `claim-*`) are rejected.
- **Exact image tag/digest matching:** `onlyForImages` matches exact tags and
  digests when specified (`repo:v1` does not match `repo:v10`).

### Shared UID 1000 POSIX Boundary & Revocation

All notebook containers execute as UID `1000` / GID `100` (`runAsUser: 1000`,
`runAsGroup: 100`). As a result:

1. **Per-project PVCs isolate projects at mount time, not via POSIX UIDs.**
   Two users who both mount the same read-write PVC share UID `1000` inside
   their containers and can read/write each other's files within that PVC.
   Keep distinct projects on separate PVCs (`claimName`), and keep shared
   reference datasets `readOnly: true` unless collaborative write access is
   explicitly intended.
2. **Stopping a user's running server is required on group removal.**
   Kubernetes attaches volumes when a pod is created and keeps them mounted for
   the lifetime of that pod. Removing a user from an `allowedGroups` group
   prevents any *future* spawn from mounting the workspace, but does not unmount
   the PVC from an already-running notebook pod. Operators (or cohort
   reconciliation when `stopServersOnRevocation: true`) must stop the user's
   active server after revoking group membership.

## 3. Group-Gated GPU & High-Memory Profiles

Any profile under `resources.profiles.<name>` can specify an optional
`allowedGroups` list of trusted JupyterHub groups:

```yaml
resources:
  storage: 50Gi
  profiles:
    small:
      limits:     { cpu: 4, memory: 8G, smarter-devices/fuse: 1, ephemeral-storage: 3Gi }
      guarantees: { cpu: 2, memory: 8G, smarter-devices/fuse: 1 }
    gpu:
      displayName: "GPU Environment (L4)"
      allowedGroups: [microscopy-gpu, cohort-micro-2026-students]
      limits:     { cpu: 8, memory: 32G, "nvidia.com/gpu": 1, smarter-devices/fuse: 1, ephemeral-storage: 3Gi }
      guarantees: { cpu: 4, memory: 16G, "nvidia.com/gpu": 1, smarter-devices/fuse: 1 }
      nodeSelector: { accelerator: nvidia-l4 }
```

### Two-Layer Enforcement

1. **Dynamic `profile_list` filtering:** `profile_access.py` wraps
   `c.KubeSpawner.profile_list` (composing cleanly after `image_releases.py`)
   so users only see profiles they are authorized to spawn. Profiles without
   `allowedGroups` remain visible to all users.
2. **Server-side pre-spawn & pod enforcement:** `profile_access.py` chains onto
   `c.Spawner.pre_spawn_hook` (and `c.KubeSpawner.modify_pod_hook` as
   defense-in-depth) to reject unauthorized profile selections or GPU resource
   requests submitted via direct Hub API calls (`POST /hub/api/users/<user>/server`)
   or resumed `user_options` after group removal. Group lookup failures fail
   closed (`403`).
3. **Backwards compatibility:** When no profile defines `allowedGroups`,
   `profile_access.install()` is a no-op.

### Multi-Tenant GPU Quota Architecture

Per-profile `allowedGroups` controls **who** may spawn GPU or high-memory
profiles, and `singleuser.extraResource` / profile limits cap each individual
pod, but a single shared `jupyter` namespace cannot enforce hard **atomic
per-group GPU quotas** inside Python spawn hooks (concurrent spawns can race
between Hub checks and Kubernetes scheduling).

For hard, atomic multi-tenant GPU quotas across faculties, labs, or courses:

- **Namespace `ResourceQuota`:** Enforce hard GPU ceilings at the Kubernetes
  API server admission layer with a `ResourceQuota` targeting
  `requests.nvidia.com/gpu` / `limits.nvidia.com/gpu` per tenant namespace.
  Kubernetes admission evaluates `ResourceQuota` atomically in etcd, preventing
  TOCTOU races under concurrent spawns.
- **Separate Faculty / Tenant Hubs:** Deploy dedicated JupyterHub instances in
  separate namespaces (each with its own `ResourceQuota`, `LimitRange`, and
  optional dedicated GPU `nodeSelector` / taints) when independent faculties or
  funded labs require guaranteed or strictly capped GPU shares that cannot be
  starved by another tenant.
- **Shared Hub + `allowedGroups` + idle culling:** Use `allowedGroups` on a
  shared Hub for authorization gating and coarse access control, paired with
  `jupyterhub.cull` idle timeouts and node-pool autoscaling caps for overall
  cluster GPU budget control.

## 4. Optional Clowder Endpoint Injection

To expose a Clowder data-management portal URL to notebook sessions without
distributing shared credentials, set `clowder.url` in the cluster config:

```yaml
clowder:
  url: https://clowder.example.org/clowder
```

- Renders `SCIDESKTOP_CLOWDER_URL` into `jupyterhub.singleuser.extraEnv`.
- Strictly validated to `https://` with a valid host and optional path prefix
  only: `http://`, embedded credentials (`user:pass@`), query strings (`?`),
  fragments (`#`), and path traversal (`..`) are rejected at render time.
- Global API keys or tokens (`clowder.apiKey`, `clowder.token`, etc.) are
  explicitly rejected; users authenticate individually to Clowder.
