#!/usr/bin/env bash
set -euo pipefail

mount_path="${LXCFS_MOUNT_PATH:-/var/lib/neurocloud-lxcfs/mnt}"

# Reject empty, relative, root, or traversal paths so mount_path always targets
# a dedicated directory.
if [[ -z "${mount_path}" || "${mount_path}" == "/" || "${mount_path}" != /* || "${mount_path}" == *".."* ]]; then
  echo "Invalid LXCFS_MOUNT_PATH: ${mount_path}" >&2
  exit 2
fi
if [[ ! "${mount_path}" =~ ^/[A-Za-z0-9._/-]+$ ]]; then
  echo "Invalid characters in LXCFS_MOUNT_PATH: ${mount_path}" >&2
  exit 2
fi
mount_path="${mount_path%/}"

# Clean up any stale fuse.lxcfs mount BEFORE mkdir/stat (which can fail with
# ENOTCONN on a dead FUSE endpoint), without touching the underlying hostPath
# bind mount.
if awk -v target="${mount_path}" '$5 == target && index($0, " - fuse.lxcfs ") > 0 { found=1 } END { exit !found }' /proc/self/mountinfo; then
  umount -l "${mount_path}"
fi

mkdir -p "${mount_path}"

# Enter PID 1's cgroup namespace so /proc/<pid>/cgroup paths resolve directly
# against the host's root cgroup hierarchy instead of this container's private
# cgroup namespace.
exec nsenter --cgroup=/proc/1/ns/cgroup -- /usr/bin/lxcfs -f --enable-cfs "${mount_path}"
