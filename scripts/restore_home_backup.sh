#!/usr/bin/env bash
# List the backup versions of home images, or restore one home from a version.
# Operator-run. A restore replaces the home image; the replaced image is kept
# on the backup volume as pre-restore-<time>. See docs/home-nfs.md.
#
# Usage: scripts/restore_home_backup.sh --list [<home>]
#        scripts/restore_home_backup.sh <home> [<version>]
#   home     directory name in the pool, the part of the PVC name after "claim-"
#   version  a name printed by --list; the newest version when left out
set -euo pipefail

NAMESPACE=home-nfs
HUB_NAMESPACE=${HUB_NAMESPACE:-jupyter}
# Match any home-image CSI driver by default (both home-image.csi.sciget.org
# and legacy home-image.csi.neurodesk.org); set DRIVER explicitly only if needed.
DRIVER=${DRIVER:-}
NODE_PREFIX=${NODE_PREFIX:-cluster-}
TIMEOUT=${TIMEOUT:-7200}
HOME_UID=${HOME_UID:-1000}
HOME_GID=${HOME_GID:-1000}

usage() { sed -n '2,10s/^# \{0,1\}//p' "$0" >&2; exit 2; }
list=false
[[ ${1:-} == --list ]] && { list=true; shift; }
home=${1:-}
version=${2:-}
$list || [[ -n $home ]] || usage
[[ -z $home || $home =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || { echo "error: '$home' is not a valid home name" >&2; exit 2; }
[[ -z $version || $version =~ ^(pre-(restore|recreate)-)?[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z$ ]] || { echo "error: '$version' is not a version name" >&2; exit 2; }

kubectl get nodes -o name | grep -q "^node/$NODE_PREFIX" || { echo "error: not connected to the $NODE_PREFIX cluster" >&2; exit 1; }

if $list; then
  script='cd /backup && for h in ${1:-*}; do [ -d "$h" ] && echo "$h:" && du -sh "$h"/*/ 2>/dev/null | sed "s|$h/||;s|/$||;s/^/  /"; done; echo; df -h /backup | tail -1'
  command=$(printf '"sh","-c",%s,"sh"%s' "$(printf %s "$script" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" "${home:+,\"$home\"}")
else
  # A mounted image must never be replaced: the node would keep writing the old one.
  # Match on CSI volumeAttributes.name regardless of driver name so both legacy
  # (home-image.csi.neurodesk.org) and current (home-image.csi.sciget.org) clusters
  # fail closed if any pod holds this home image mounted.
  using=$(kubectl -n "$HUB_NAMESPACE" get pods -o json | python3 -c '
import json, sys
driver, home = sys.argv[1:]
for pod in json.load(sys.stdin)["items"]:
    for volume in pod["spec"].get("volumes", []):
        csi = volume.get("csi") or {}
        vol_driver = csi.get("driver") or ""
        if csi.get("volumeAttributes", {}).get("name") == home and (
            (driver and vol_driver == driver)
            or (not driver and vol_driver.startswith("home-image.csi."))
        ):
            print(pod["metadata"]["name"])' "$DRIVER" "$home")
  [[ -z $using ]] || { echo "error: pod $using has this home mounted. Stop the user's server first." >&2; exit 1; }
  command=$(printf '"python3","/scripts/backup_homes.py","restore","--uid","%s","--gid","%s","%s"%s' "$HOME_UID" "$HOME_GID" "$home" "${version:+,\"$version\"}")
fi

job=home-nfs-restore-$(date +%s)
# The Job reuses the pod of the backup CronJob, so it mounts the same volumes
# on the same node. Match activeDeadlineSeconds to TIMEOUT so an operator-side
# timeout cannot leave a long-running restore job active in the background.
kubectl -n "$NAMESPACE" get cronjob home-nfs-backup -o json | python3 -c '
import json, sys
template = json.load(sys.stdin)["spec"]["jobTemplate"]["spec"]
template["template"]["spec"]["containers"][0]["command"] = json.loads("[" + sys.argv[2] + "]")
template["backoffLimit"] = 0
template["activeDeadlineSeconds"] = int(sys.argv[3])
template["ttlSecondsAfterFinished"] = 86400
print(json.dumps({"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": sys.argv[1]}, "spec": template}))
' "$job" "$command" "$TIMEOUT" | kubectl -n "$NAMESPACE" create -f - >&2

deadline=$((SECONDS + TIMEOUT + 60))
status=1
while ((SECONDS < deadline)); do
  state=$(kubectl -n "$NAMESPACE" get job "$job" -o jsonpath='{range .status.conditions[?(@.status=="True")]}{.type} {end}')
  case $state in
    *Complete*) status=0; break ;;
    *Failed*) break ;;
  esac
  sleep 5
done
kubectl -n "$NAMESPACE" logs "job/$job"
if [[ $status -ne 0 ]]; then
  echo "error: Job $job did not complete. If it removed the home image, the saved copy is in pre-restore-* on the backup volume." >&2
  exit 1
fi
$list || echo "Restore finished. The user's next server start mounts the restored image."
