#!/usr/bin/env bash
# Copy one user's Cinder home into a home image in the home-nfs pool. The image
# driver creates the image on first mount. Operator-run, one user at a time.
# Safe to rerun, and it never deletes anything.
#
# Usage: scripts/migrate_home_to_nfs.sh [--dry-run] [--from-pool] <slug-or-claim-name>
#   slug         the part of the PVC name after "claim-"
#   --dry-run    print the Job manifest and make no cluster calls
#   --from-pool  copy from the home's plain directory in the pool instead of
#                the Cinder claim. Only for homes from the first pilot, which
#                kept files directly on NFS.
set -euo pipefail

NAMESPACE=jupyter
DRIVER=${DRIVER:-home-image.csi.sciget.org}
# The image size must match what the Hub requests, or the first start grows it.
CONFIG_FILE=${CONFIG_FILE:-$(dirname "$0")/../config/config.yaml}
NODE_PREFIX=${NODE_PREFIX:-cluster-}
TIMEOUT=${TIMEOUT:-3600}
# instrumentisto/rsync-ssh alpine3.20 manifest list, pinned by digest.
IMAGE=${IMAGE:-instrumentisto/rsync-ssh:alpine3.20@sha256:4be6ddee68294f4ab97e2a4bfa78d21e3809354ec35019c97e4ca6ba52b90812}

POOL_DIR=${POOL_DIR:-/var/lib/home-image/pool}

dry_run=false
from_pool=false
while [[ ${1:-} == --* ]]; do
  case $1 in
    --dry-run) dry_run=true ;;
    --from-pool) from_pool=true ;;
    *) echo "error: unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
[[ $# -eq 1 ]] || { echo "usage: $0 [--dry-run] [--from-pool] <slug-or-claim-name>" >&2; exit 2; }

slug=${1#claim-}
if [[ ! $slug =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]]; then
  echo "error: '$slug' is not a valid home slug" >&2
  exit 2
fi
if [[ -z ${SIZE_GIB:-} ]]; then
  SIZE_GIB=$(python3 -c '
import sys, yaml
cfg = (yaml.safe_load(open(sys.argv[1])) or {}).get("homeNfs") or {}
default_q = int(cfg.get("quotaGiB") or 0)
user_q = (cfg.get("userQuotaGiB") or {}).get(sys.argv[2])
q = max(int(user_q), default_q) if isinstance(user_q, int) and not isinstance(user_q, bool) and user_q > 0 else default_q
print(q if q > 0 else "")
' "$CONFIG_FILE" "$slug" 2>/dev/null || true)
fi
[[ ${SIZE_GIB:-} =~ ^[0-9]+$ ]] || { echo "error: could not read homeNfs.quotaGiB (or userQuotaGiB.$slug); set SIZE_GIB" >&2; exit 2; }
claim=claim-$slug
suffix=$(printf %s "$slug" | cksum | cut -d' ' -f1)
job=migrate-home-${slug:0:36}-$suffix
job=${job//--/-}
if $from_pool; then
  # The driver mounts the pool on the node before it mounts the image, so
  # kubelet retries this volume until the directory appears. The image file
  # lives in the same directory and must not be copied into itself. The first
  # pilot left its marker there; copying it would make a rerun skip the copy.
  source_name="pool directory $slug"
  old_volume="hostPath: { path: $POOL_DIR/$slug, type: Directory }"
  exclude="--exclude=/lost+found --exclude=/home.img --exclude=/.home-nfs-migrated"
else
  source_name=$claim
  old_volume="persistentVolumeClaim: { claimName: $claim, readOnly: true }"
  exclude="--exclude=/lost+found"
fi

manifest() {
  cat <<YAML
apiVersion: batch/v1
kind: Job
metadata:
  name: $job
  namespace: $NAMESPACE
  labels: { app.kubernetes.io/name: migrate-home-to-nfs }
spec:
  backoffLimit: 0
  template:
    metadata:
      labels: { app.kubernetes.io/name: migrate-home-to-nfs }
    spec:
      restartPolicy: Never
      nodeSelector: { capi.stackhpc.com/node-group: app-worker-200g }
      securityContext: { runAsUser: 1000, runAsGroup: 1000 }
      containers:
      - name: rsync
        image: $IMAGE
        command:
        - /bin/sh
        - -ec
        - |
          # A rerun after cutover would overwrite newer files with old ones.
          if [ -e /new/.home-nfs-migrated ]; then
            echo "already migrated: /new/.home-nfs-migrated exists, nothing copied"
            exit 0
          fi
          opts="-aH --omit-link-times --numeric-ids $exclude"
          rsync \$opts /old/ /new/
          diff=\$(rsync \$opts --dry-run --checksum --itemize-changes /old/ /new/)
          if [ -n "\$diff" ]; then
            echo "verification found differences:"
            echo "\$diff"
            exit 1
          fi
          date -u +%Y-%m-%dT%H:%M:%SZ > /new/.home-nfs-migrated
          echo "verified: /new matches /old"
        volumeMounts:
        - { name: old, mountPath: /old, readOnly: true }
        - { name: new, mountPath: /new }
      volumes:
      - name: old
        $old_volume
      - name: new
        csi:
          driver: $DRIVER
          volumeAttributes: { name: $slug, sizeGiB: "$SIZE_GIB" }
YAML
}

if $dry_run; then
  manifest
  exit 0
fi

kc() { kubectl -n "$NAMESPACE" "$@"; }

echo "context: $(kubectl config current-context)"
nodes=$(kubectl get nodes -o name)
if ! grep -q "^node/$NODE_PREFIX" <<<"$nodes"; then
  echo "error: no node named $NODE_PREFIX*; this is not the expected cluster" >&2
  exit 1
fi

$from_pool || kc get pvc "$claim" >/dev/null
kubectl get csidriver "$DRIVER" >/dev/null

if kc get job "$job" >/dev/null 2>&1; then
  echo "Job $job already exists; reporting its state."
else
  users=$(kc get pods -o jsonpath='{range .items[*]}{.metadata.name}{" "}{range .spec.volumes[*]}{.persistentVolumeClaim.claimName}{" "}{end}{"\n"}{end}')
  if grep -Eq "^jupyter-$slug( |$)| $claim( |$)" <<<"$users"; then
    echo "error: a pod uses $claim or jupyter-$slug exists. Stop the user's server first." >&2
    exit 1
  fi
  manifest | kc apply -f -
fi

echo "waiting up to ${TIMEOUT}s for Job $job"
deadline=$((SECONDS + TIMEOUT))
while :; do
  succeeded=$(kc get job "$job" -o jsonpath='{.status.succeeded}')
  failed=$(kc get job "$job" -o jsonpath='{.status.failed}')
  [[ ${succeeded:-0} -ge 1 || ${failed:-0} -ge 1 ]] && break
  if ((SECONDS > deadline)); then
    echo "timed out; the Job keeps running. Inspect: kubectl -n $NAMESPACE logs job/$job" >&2
    exit 1
  fi
  sleep 10
done

kc logs "job/$job" --tail=50 || true
if [[ ${succeeded:-0} -ge 1 ]]; then
  cat <<TXT

Copy and verification succeeded for $source_name.
Next: add this user's Hub username to homeNfs.pilotUsers in config/config.yaml
(the file charts/apps/config/config.yaml links to), then push. The user's next
server start mounts the home image. Nothing was deleted; the source stays untouched.
TXT
else
  cat >&2 <<TXT

The Job failed. The source and the home image were left as they are.
Inspect: kubectl -n $NAMESPACE describe job/$job
To retry, delete the failed Job yourself and rerun this script.
TXT
  exit 1
fi
