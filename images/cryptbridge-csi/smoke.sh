#!/usr/bin/env bash
# Smoke test for the CryptBridge CSI image: the binary runs and reports the
# version it was built with, every host tool the driver calls is installed, and the
# license text is there.
# Needs no privileges, so it opens no encrypted device.
set -euo pipefail

IMAGE="${1:?usage: smoke.sh <image> <expected version>}"
VERSION="${2:?usage: smoke.sh <image> <expected version>}"

actual="$(docker run --rm --network=none "$IMAGE" version)"
if [ "$actual" != "$VERSION" ]; then
  echo "ERROR: $IMAGE reports version '$actual', expected '$VERSION'" >&2
  exit 1
fi

docker run --rm --network=none --entrypoint sh "$IMAGE" -ec '
  for tool in cryptsetup dmsetup blockdev blkid mount umount \
      fsck mkfs.ext4 resize2fs mkfs.xfs xfs_growfs; do
    command -v "$tool" >/dev/null || { echo "ERROR: $tool is missing" >&2; exit 1; }
  done
  cryptsetup --version
  grep -q "Apache License" /usr/share/doc/cryptbridge-csi/LICENSE || {
    echo "ERROR: the license text is missing" >&2; exit 1
  }'
