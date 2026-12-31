# ArgoCD Applications

The app-of-apps chart in `charts/apps/templates/` defines nine ArgoCD Applications.

| Application | File | Enable Condition | Notes |
|---|---|---|---|
| `argo` | `argo.yml` | Always | Passes `server.yaml` and `secrets.yaml`. |
| `apps` | `apps.yml` | Always | Self-referential app-of-apps; generates `jupyterToken`. |
| `jupyter` | `jupyter.yml` | `.Values.jupyter.enabled` | Optional NetworkPolicy, AppArmor, Seccomp profiles, and optional OpenNeuro mount. |
| `monitoring` | `monitoring.yml` | `security.logging: true` | Multi-source app using kube-prometheus-stack, a long-retention JupyterHub analytics Prometheus, and repo-local dashboards under `charts/monitoring/dashboards/`. |
| `mounts` | `mounts.yml` | `.Values.cvmfsServer` set | Passes the CVMFS server URL plus Squid and optional OpenNeuro toggles inline. |
| `home-nfs` | `home-nfs.yml` | `.Values.homeNfs.enabled` true | Passes pool size, home image size, driver image, fixed ClusterIP, backup settings and optional overrides inline. See `docs/home-nfs.md`. |
| `security` | `security.yml` | Any `security.*` flag true | Multi-source app using DNS values and the upstream `kubernetes-sigs/security-profiles-operator` chart (pinned to `v1.0.0`), deployed into the upstream `security-profiles-operator` namespace. |
| `traefik` | `traefik.yml` | `traefik` set in `config/server.yaml` | Upstream Traefik ingress behind an Octavia load balancer, using `traefik.loadBalancerIP` from `config/server.yaml`. |
| `cryptnono` | `cryptnono.yml` | `security.cryptnono: true` | Uses the upstream chart and external CryptoNetPol values. |
| `webknossos` | `webknossos.yml` | `webknossos.enabled: true` | Optional standalone WEBKNOSSOS deployment with JupyterHub OAuth2 bridge. See `docs/webknossos.md`. |
| `openmetadata` | `openmetadata.yml` | `openmetadata.enabled: true` | Optional OpenMetadata deployment with JupyterHub OIDC broker. See `docs/openmetadata.md`. |
| `omop` | `omop.yml` | `omop.enabled: true` | Optional shared OMOP VRE services (CDM v5.5 PostgreSQL, ATLAS 3, WebAPI 3, Ares, JupyterHub OIDC/ForwardAuth broker) with `Prune=false` and SOPS/external-secret XOR support. See `docs/omop-vre.md`. |
| `data2evidence` | `data2evidence.yml` | `data2evidence.enabled: true` | Experimental opt-in OHDSI Data2Evidence v0.19-beta deployment (Trex-native IdP, hard-blocked public ingress until acknowledged). See `docs/omop-vre.md`. |
| `tre` | `tre.yml` | `tre.enabled: true` | Optional sealed trusted research environment JupyterHub in the namespaces `tre` and `tre-data`, and with `tre.airlock.enabled` also `tre-airlock` and `tre-run`, with `Prune=false` and SOPS/external-secret XOR support. Requires Cilium. See `docs/tre-hub.md`. |
| `tre-storage` | `tre-storage.yml` | `treStorage.enabled: true` | Optional encrypted volumes for `tre`: the CryptBridge CSI driver in `cryptbridge-system`, its keys in `tre-storage-keys`, the StorageClass `tre-luks` and the policy that keeps it to the TRE. Always in the project `appProjects.platform`, and never pruned automatically. Needs the SOPS file `secrets/tre-storage.yaml`. See `docs/tre-volume-encryption.md`. |

`tre.yml` writes the values of its chart as one line of JSON in `helm.values`. The
other templates write YAML there. Do not use `helm.valuesObject` for `tre`: Argo CD
turns the object into YAML again before it calls Helm, which leaves out the quotes
around a key such as `<<` and gives Helm no values at all after an error. It passes
the text in `helm.values` on unchanged.

## Security Flags

`config/config.yaml` and `charts/apps/config/config.yaml` both expose a
`security:` block. Those flags are consumed by the app-of-apps chart and map to
separate controls rather than a single profile.

- `security.cryptnono`: creates the separate `cryptnono` ArgoCD Application and installs the upstream `cryptnono` chart with the repo-local detector set from `charts/security/assets/cryptonetpol/cryptnono.yml`. This optional application is disabled by default; when enabled, it detects mining-like binaries, command strings, pool names, and protocols.
- `security.DNSFilter`: enables the `charts/security/templates/DNSFilter.yml` manifest, which writes a `coredns-custom` ConfigMap in `kube-system`. CoreDNS then returns `NXDOMAIN` for the regex-defined mining domains listed in `charts/security/assets/cryptonetpol/DNS.yml`.
- `security.appArmor`: installs the upstream `kubernetes-sigs/security-profiles-operator` (pinned to `v1.0.0`) and enables the local `AppArmorProfile` named `notebook` from `charts/security/templates/AppArmor.yml`, attaching it to Jupyter single-user containers. The profile is written entirely with the operator's structured `abstract` fields (no fork-only `spec.abstract.extra` raw-rule injection). It permits broad file/exec access, including both `/` and `/**`; the explicit `/` entry is required because rootless Singularity/Apptainer opens the disconnected root directory while entering its shared mount namespace, and AppArmor's `/**` pattern does not match `/` itself. The profile also includes `sys_rawio` in `allowedCapabilities`, which is the upstream switch that emits `mount`/`umount` rules — required so unprivileged Singularity/Apptainer can set up its overlay/bind mounts inside the notebook. AppArmor does not perform crypto-miner detection; when `security.cryptnono` is enabled, Cryptnono's execwhacker provides that separate cluster-wide control.
- `security.seccomp`: installs the upstream `kubernetes-sigs/security-profiles-operator` (pinned to `v1.1.2`) and enables the cluster-scoped `security-profiles-operator.x-k8s.io/v1` `SeccompProfile` named `notebook` from `charts/security/templates/SecComp.yml`, attaching it to Jupyter single-user containers as `operator/notebook.json`. The profile is **enforcing** by default (`defaultAction: SCMP_ACT_ERRNO`, returning `EPERM` for unmatched syscalls) and supports both `SCMP_ARCH_X86_64` and `SCMP_ARCH_AARCH64`. Its allowlist is aligned with `scidesktop`'s runtime-verified Apptainer profile (`deploy/seccomp-apptainer.json`): it allows standard container, Jupyter/desktop, Slurm, and unprivileged Apptainer user-namespace syscalls (`clone`, `clone3`, `unshare`, `setns`, `mount`, `umount2`, `pivot_root`, `chroot`, `sethostname`), restricts `socket`/`socketpair` to `AF_UNIX`, `AF_INET`/`AF_INET6` stream/datagram, and `AF_NETLINK` (`NETLINK_ROUTE`, `NETLINK_SOCK_DIAG`, `NETLINK_KOBJECT_UEVENT`), blocks `TIOCSTI` (`0x5412`) across 32-bit masked `ioctl` rules, explicitly denies the legacy `socketcall` multiplexer with `ENOSYS` (`38`), and blocks high-risk syscalls (`io_uring_*`, `bpf`, `userfaultfd`, `kexec_*`, `open_by_handle_at`, `name_to_handle_at`, `perf_event_open`, `init_module`, `finit_module`, `delete_module`, `reboot`, `swapon`, `swapoff`, `ptrace`, `keyctl`, etc.).
- `security.seccompLogOnly`: optional strict boolean (default `false`). When set to `true` alongside `security.seccomp: true`, switches `SeccompProfile/notebook` to audit-only mode (`defaultAction: SCMP_ACT_LOG`) for temporary rollout testing while retaining the explicit `socketcall` denial. Leave `false` in production so enforcement stays fail-closed.
  - **Safe rollout / migration:** Sync the `security` Application first and confirm `kubectl get seccompprofile notebook` reports `Installed` across all worker nodes before syncing `jupyter` with `security.seccomp: true`. On clusters upgrading from the legacy audit-only `log` (`operator/log.json`) profile, existing running single-user pods keep their already-loaded kernel BPF filter until recycled, and SPO's in-use finalizer protects the old profile until those pods terminate. To trial on a new workload image first, enable `security.seccomp: true` with `security.seccompLogOnly: true`, review SPO/audit logs, and then remove `seccompLogOnly` (or set it to `false`) to enforce.
- `security.logging`: enables the `monitoring` ArgoCD Application (Grafana, Prometheus, Loki, and Alloy) and the Security Profiles Operator log-enricher settings. In practice this turns on the repo's monitoring/log shipping path for these components instead of only the hardening primitives.
- `security.netpol`: changes the `jupyter` Application source configuration so it also loads `charts/security/assets/cryptonetpol/NetworkPolicy.yml`. That overlay keeps JupyterHub's built-in single-user NetworkPolicy enabled but replaces the broad default egress shortcuts with a stricter CryptoNetPol-managed port/IP allow+deny set.

The `security` Application must target the `security-profiles-operator`
namespace while using the upstream SPO chart. The chart's bundled CRDs and
webhook CA injection annotations hardcode that namespace; installing it into a
different namespace leaves the conversion and admission webhooks pointing at a
missing service or an invalid CA bundle.

## Sync Details

All Applications have the `resources-finalizer.argocd.argoproj.io` finalizer. Deleting an Application cascade-deletes its child resources.

Default sync options:

- `CreateNamespace=true`, except for `tre` and `tre-storage`, whose charts have their Namespaces
- `PruneLast=true`
- `ApplyOutOfSyncOnly=true`
- `ServerSideApply=true`

The `jupyter` Application uses `RespectIgnoreDifferences=true` so ArgoCD does
not overwrite generated JupyterHub proxy tokens that are intentionally ignored.
It also adds a stable Hub pod annotation derived from the OAuth configuration so
GitHub OAuth client rotations restart the Hub without rotating the proxy token.

## External Repositories

Some Applications fetch external repositories or charts at sync time:

- `kubernetes-sigs/security-profiles-operator`, tag `v1.0.0` (stock upstream, installed into `security-profiles-operator`; the previous `neurodesk/security-profiles-operator` fork is no longer required)
- `https://cryptnono.github.io/cryptnono/`

Repo-local security overlays now live under `charts/security/assets/cryptonetpol/`, and repo-local Grafana dashboard manifests live under `charts/monitoring/dashboards/`. When changing these integrations, update `charts/apps/templates/*.yml` rather than hardcoding values in child charts.
