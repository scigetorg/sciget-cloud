# Contributing to SciGet Cloud

## Repository Layout

- `charts/`: Reusable, infrastructure-agnostic Helm charts (`argo`, `apps`,
  `jupyter`, `home-nfs`, `mounts`, `monitoring`, `security`, `webknossos`).
- `images/`: Custom container image sources (`argo`, `home-image-csi`,
  `ai-ready`, `lxcfs`).
- `examples/`: Sanitized example cluster configurations for different
  infrastructures (`openstack-magnum`, `k3s-generic`).
- `docs/`: Architecture docs and operational runbooks.
- `scripts/` & `tests/`: Validation scripts and unit tests.

## Guidelines

1. **No production secrets or cluster-specific PII:** Never commit real cluster
   secrets, SOPS files, personal email lists, floating IPs, or private cluster
   hostnames to this repository. Those belong in your private fleet repository.
2. **Infrastructure-agnostic defaults:** Keep cloud-provider, CNI, OIDC, and
   node-group specifics opt-in via values rather than hardcoded in chart
   defaults.
3. **Digest pinning:** Pin container images by `@sha256:` digest, especially
   for privileged DaemonSets and init containers.
4. **Validation:** Run Helm template rendering across `examples/` and all
   Python unit tests before opening a pull request.
