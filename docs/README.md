# NeuroCloud Documentation

This directory contains operator and architecture documentation for NeuroCloud. Keep durable reference material here and keep `AGENTS.md` limited to agent-facing workflow rules.

## Index

- `architecture.md`: chart layout, value layering, branch/environment model, and key paths.
- `argocd-applications.md`: app-of-apps wiring, generated Applications, sync options, and external repositories.
- `install.md`: bootstrap flow, OAuth/webhook setup, `server.yaml`, SOPS key setup, and first Argo sync.
- `secrets.md`: SOPS and `helm-secrets` workflow.
- `networking.md`: exposed services, ingress, TLS, and DNS override.
- `storage.md`: Cinder volumes, CVMFS, and OpenNeuro storage overview.
- `openmetadata.md`: optional OpenMetadata catalog deployment and JupyterHub OIDC broker.
- `omop-vre.md`: OMOP VRE shared services (CDM v5.5 PostgreSQL, ATLAS 3, WebAPI 3, Ares, optional Data2Evidence), shared read-only mounts, and Phase 1 egress/download controls.
- `omop-vre-workshop.md`: staging and checking the OMOP desktop workshop, lost-session evidence, and faults owned by other repositories.
- `tre-hub.md`: sealed trusted research environment hub: threat model, design contract, and operation.
- `tre-airlock.md`: design contract of the TRE airlock, the only way a result leaves the TRE. Not implemented yet.
- `tre-volume-encryption.md`: encryption of the TRE volumes: evaluation, key custody, qualification, and the operator procedure.
- `tre-airlock-check-cases.md`: the files that the check of the airlock has to pass or refuse. Normative, read by its unit test.
- `home-nfs.md`: in-cluster NFS home pilot, migration, gates and rollback.
- `monitoring.md`: Prometheus/Grafana/Loki layout and long-retention JupyterHub analytics.
- `cvmfs.md`: CVMFS CSI, health probe, Squid proxy, and proxy rollout notes.
- `cvmfs-cache-stats.md`: CVMFS local cache, Squid cache, and probe inspection commands.
- `runbooks/operator-maintenance.md`: cluster access, teardown, and common operator inspection commands.
- `jupyterhub-oom-notifications.md`: user-facing OOM notification behavior and alerts.
- `jupyterhub-spawn-failures.md`: spawn failure handling and Hub restart policy.
- `jupyterhub-home-autoresize.md`: automatic user home PVC expansion and next-start warning behavior.
- `jupyterhub-pod-resize.md`: opt-in in-place CPU/memory pod resizing (`pods/resize`) and scheduler prerequisites.
- `jupyterhub-job-keepalive.md`: keeping notebook pods up while scheduled jobs or agent runs are in progress.
- `jupyterhub-user-approval.md`: manual approval gate for external JupyterHub identities (GitHub and ORCID).
- `orcid-auth.md`: opt-in ORCID OAuth2/OIDC configuration, namespace isolation, and downstream SSO mapping.

- `runbooks/matlab-apparmor-sockets.md`: scoped MATLAB mutex socket permissions and branch-compatible deployment.
