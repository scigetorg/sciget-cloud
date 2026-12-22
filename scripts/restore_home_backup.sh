#!/usr/bin/env bash
# List, verify, or restore home image backups (single home or full pool).
# Operator-run. A restore replaces the home image; the replaced image is kept
# on the backup volume as pre-restore-<time>. See docs/home-nfs.md.
#
# Usage: scripts/restore_home_backup.sh --list [--standalone] [<home>]
#        scripts/restore_home_backup.sh --verify [--standalone] (<home> [<version>] | --all | --sample <N>)
#        scripts/restore_home_backup.sh --restore-all [--dry-run] [--overwrite] [--standalone]
#        scripts/restore_home_backup.sh [--standalone] <home> [<version>]
#   home          directory name in the pool, the part of the PVC name after "claim-"
#   version       a name printed by --list (including pre-restore-* / pre-recreate-*); newest when omitted
#   --overwrite   in --restore-all mode, replace homes that already exist in the pool (default skips existing)
#   --standalone  drop podAffinity to home-nfs (for DR when deploy/home-nfs is scaled to 0)
set -euo pipefail

NAMESPACE=home-nfs
HUB_NAMESPACE=${HUB_NAMESPACE:-jupyter}
# Match any home-image CSI driver by default (both home-image.csi.sciget.org
# and legacy home-image.csi.neurodesk.org); set DRIVER explicitly only if needed.
DRIVER=${DRIVER:-}
NODE_PREFIX=${NODE_PREFIX:-cluster-}
TIMEOUT_SET=${TIMEOUT:+true}
TIMEOUT=${TIMEOUT:-7200}
HOME_UID=${HOME_UID:-1000}
HOME_GID=${HOME_GID:-1000}

usage() { sed -n '2,14s/^# \{0,1\}//p' "$0" >&2; exit 2; }
mode=restore
mode_explicit=false
standalone=false
dry_run=false
overwrite=false
verify_all=false
sample=""
positional=()

set_mode() {
  if $mode_explicit; then
    echo "error: specify only one of --list, --verify, or --restore-all" >&2
    exit 2
  fi
  mode=$1
  mode_explicit=true
}

while [[ $# -gt 0 ]]; do
  case $1 in
    --list) set_mode list ;;
    --verify) set_mode verify ;;
    --restore-all) set_mode restore-all ;;
    --standalone) standalone=true ;;
    --dry-run) dry_run=true ;;
    --overwrite) overwrite=true ;;
    --all) verify_all=true ;;
    --sample)
      shift
      [[ $# -gt 0 && $1 =~ ^[1-9][0-9]*$ ]] || { echo "error: --sample requires a positive integer" >&2; exit 2; }
      sample=$1
      ;;
    -h|--help) usage ;;
    --*) echo "error: unknown option $1" >&2; exit 2 ;;
    *) positional+=("$1") ;;
  esac
  shift
done

home=${positional[0]:-}
version=${positional[1]:-}
[[ ${#positional[@]} -le 2 ]] || usage
[[ -z $home || $home =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || { echo "error: '$home' is not a valid home name" >&2; exit 2; }
[[ -z $version || $version =~ ^(pre-(restore|recreate)-)?[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z$ ]] || { echo "error: '$version' is not a version name" >&2; exit 2; }

# Reject flags and arguments that do not apply to the selected mode.
case $mode in
  list)
    if $dry_run || $overwrite || $verify_all || [[ -n $sample || -n $version ]]; then
      echo "error: invalid option or argument for --list" >&2
      exit 2
    fi
    ;;
  restore)
    if $dry_run || $overwrite || $verify_all || [[ -n $sample ]] || [[ -z $home ]]; then
      echo "error: --dry-run, --overwrite, --all, and --sample are not valid for single-home restore" >&2
      exit 2
    fi
    ;;
  verify)
    if $dry_run || $overwrite; then
      echo "error: --dry-run and --overwrite are not valid for --verify" >&2
      exit 2
    fi
    selectors=0
    $verify_all && selectors=$((selectors + 1))
    [[ -n $sample ]] && selectors=$((selectors + 1))
    [[ -n $home ]] && selectors=$((selectors + 1))
    if [[ $selectors -ne 1 ]]; then
      echo "error: --verify requires exactly one of <home> [<version>], --all, or --sample <N>" >&2
      exit 2
    fi
    ;;
  restore-all)
    if $verify_all || [[ -n $sample || -n $home ]]; then
      echo "error: --restore-all does not accept a home name, --all, or --sample" >&2
      exit 2
    fi
    if [[ -z $TIMEOUT_SET ]]; then
      TIMEOUT=21600
    fi
    ;;
esac

kubectl get nodes -o name | grep -q "^node/$NODE_PREFIX" || { echo "error: not connected to the $NODE_PREFIX cluster" >&2; exit 1; }

check_active_pods() {
  local target_home=${1:-}
  kubectl -n "$HUB_NAMESPACE" get pods -o json | python3 -c '
import json, sys
driver, target_home = sys.argv[1:]
for pod in json.load(sys.stdin)["items"]:
    if pod.get("status", {}).get("phase") in ("Succeeded", "Failed"):
        continue
    for volume in pod["spec"].get("volumes", []):
        csi = volume.get("csi") or {}
        vol_driver = csi.get("driver") or ""
        vol_home = csi.get("volumeAttributes", {}).get("name") or ""
        matches_driver = (driver and vol_driver == driver) or (not driver and vol_driver.startswith("home-image.csi."))
        if matches_driver and (not target_home or vol_home == target_home):
            print(pod["metadata"]["name"], f"({vol_home})")' "$DRIVER" "$target_home"
}

drop_pool_mount=false
case $mode in
  list)
    script='cd /backup && for h in ${1:-*}; do [ -d "$h" ] && echo "$h:" && du -sh "$h"/*/ 2>/dev/null | sed "s|$h/||;s|/$||;s/^/  /"; done; echo; df -h /backup | tail -1'
    command=$(printf '"sh","-c",%s,"sh"%s' "$(printf %s "$script" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" "${home:+,\"$home\"}")
    $standalone && drop_pool_mount=true
    job_prefix="home-nfs-list"
    ;;
  verify)
    args=("python3" "/scripts/backup_homes.py" "verify")
    if $verify_all; then
      args+=("--all")
    elif [[ -n $sample ]]; then
      args+=("--sample" "$sample")
    else
      args+=("$home")
      [[ -n $version ]] && args+=("$version")
    fi
    command=$(python3 -c 'import json, sys; print(",".join(json.dumps(a) for a in sys.argv[1:]))' "${args[@]}")
    $standalone && drop_pool_mount=true
    job_prefix="home-nfs-verify"
    ;;
  restore)
    # A mounted image must never be replaced: the node would keep writing the old one.
    using=$(check_active_pods "$home")
    [[ -z $using ]] || { echo "error: pod $using has this home mounted. Stop the user's server first." >&2; exit 1; }
    command=$(printf '"python3","/scripts/backup_homes.py","restore","--uid","%s","--gid","%s","%s"%s' "$HOME_UID" "$HOME_GID" "$home" "${version:+,\"$version\"}")
    job_prefix="home-nfs-restore"
    ;;
  restore-all)
    if ! $dry_run; then
      using=$(check_active_pods "")
      [[ -z $using ]] || { echo -e "error: active notebook pod(s) still mount home images:\n$using\nStop all servers before running --restore-all." >&2; exit 1; }
    fi
    args=("python3" "/scripts/backup_homes.py" "restore-all" "--uid" "$HOME_UID" "--gid" "$HOME_GID")
    $overwrite && args+=("--overwrite")
    $dry_run && args+=("--dry-run")
    command=$(python3 -c 'import json, sys; print(",".join(json.dumps(a) for a in sys.argv[1:]))' "${args[@]}")
    job_prefix="home-nfs-restore"
    ;;
esac

job=${job_prefix}-$(date +%s)
# The Job reuses the pod of the backup CronJob, so it mounts the same volumes
# on the same node. Match activeDeadlineSeconds to TIMEOUT so an operator-side
# timeout cannot leave a long-running restore job active in the background.
kubectl -n "$NAMESPACE" get cronjob home-nfs-backup -o json | python3 -c '
import json, sys
job_name, cmd_items, timeout, standalone, drop_pool = sys.argv[1:6]
template = json.load(sys.stdin)["spec"]["jobTemplate"]["spec"]
pod_spec = template["template"]["spec"]
pod_spec["containers"][0]["command"] = json.loads("[" + cmd_items + "]")
if standalone == "true":
    pod_spec.pop("affinity", None)
if drop_pool == "true":
    pod_spec["volumes"] = [v for v in pod_spec.get("volumes", []) if v.get("name") != "pool"]
    pod_spec["containers"][0]["volumeMounts"] = [
        m for m in pod_spec["containers"][0].get("volumeMounts", []) if m.get("name") != "pool"
    ]
template["backoffLimit"] = 0
template["activeDeadlineSeconds"] = int(timeout)
template["ttlSecondsAfterFinished"] = 86400
print(json.dumps({"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": job_name}, "spec": template}))
' "$job" "$command" "$TIMEOUT" "$standalone" "$drop_pool_mount" | kubectl -n "$NAMESPACE" create -f - >&2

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
  echo "error: Job $job did not complete. If it removed a home image, the saved copy is in pre-restore-* on the backup volume." >&2
  exit 1
fi
case $mode in
  restore) echo "Restore finished. The user's next server start mounts the restored image." ;;
  restore-all) $dry_run || echo "Bulk restore finished." ;;
  verify) echo "Backup verification succeeded." ;;
esac
