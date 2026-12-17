# Vendored `cvmfs-csi` Helm Chart

This directory contains the unmodified upstream `cvmfs-csi` Helm chart vendored
locally so `helm dep up charts/mounts`, CI validation, and Argo CD manifest
generation do not depend on `registry.cern.ch` availability.

- **Upstream repository:** https://github.com/cvmfs-contrib/cvmfs-csi
- **Version / Tag:** `2.6.0` (`v2.6.0`)
- **License:** Apache-2.0 (see `LICENSE`)
- **Upstream OCI reference:** `oci://registry.cern.ch/kubernetes/charts/cvmfs-csi:2.6.0`
- **Upstream OCI manifest SHA-256:** `sha256:b6669f139c4b002a899c3e7bbb3d763a1706e1b63b35f8a771f3b0b0cffeabb3`
- **Upstream `.tgz` SHA-256:** `d36e4899500c71da2dd29b565fc3d7d1651533bfea3ccca8005e7dfb57199621`

## Updating

1. Pull the new chart version from `oci://registry.cern.ch/kubernetes/charts/cvmfs-csi`
   and verify its OCI manifest and `.tgz` SHA-256 digests.
2. Replace this directory with the extracted chart files, keeping `LICENSE` and
   updating the digests in this file.
3. Update the `version` in `charts/mounts/Chart.yaml`, mirror and pin any new
   container image digests in `charts/mounts/values.yaml`, and run the full
   `charts/mounts` test suite.
