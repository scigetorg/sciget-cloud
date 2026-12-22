#!/usr/bin/env bash
# List, verify, or restore JupyterHub SQLite backups (jupyterhub.sqlite and
# user-approval.sqlite3) from the hub-db-backup PVC.
#
# Usage: scripts/restore_hub_db_backup.sh --list
#        scripts/restore_hub_db_backup.sh --verify [<version>]
#        scripts/restore_hub_db_backup.sh [<version>]
#
# Before restoring, pause ArgoCD auto-sync so selfHeal cannot scale deploy/hub
# back up during the restore, then scale deploy/hub to 0:
#   kubectl -n argo patch app apps    --type=merge -p '{"spec":{"syncPolicy":{"automated":null}}}'
#   kubectl -n argo patch app jupyter --type=merge -p '{"spec":{"syncPolicy":{"automated":null}}}'
#   kubectl -n jupyter scale deploy/hub --replicas=0
#   kubectl -n jupyter wait --for=delete pod -l app=jupyterhub,component=hub --timeout=120s
# After restore completes, scale deploy/hub back to 1 and re-enable auto-sync
# on apps (which restores jupyter auto-sync on its next sync).
set -euo pipefail

NAMESPACE=${HUB_NAMESPACE:-jupyter}
ARGO_NAMESPACE=${ARGO_NAMESPACE:-argo}
NODE_PREFIX=${NODE_PREFIX:-cluster-}
TIMEOUT=${TIMEOUT:-1800}

usage() { sed -n '2,16s/^# \{0,1\}//p' "$0" >&2; exit 2; }
mode=restore
mode_explicit=false
version=""

set_mode() {
  if $mode_explicit; then
    echo "error: specify only one of --list or --verify" >&2
    exit 2
  fi
  mode=$1
  mode_explicit=true
}

while [[ $# -gt 0 ]]; do
  case $1 in
    --list) set_mode list ;;
    --verify) set_mode verify ;;
    -h|--help) usage ;;
    --*) echo "error: unknown option $1" >&2; exit 2 ;;
    *)
      [[ -z $version ]] || usage
      version=$1
      ;;
  esac
  shift
done

[[ -z $version || $version =~ ^(pre-restore-)?[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z$ ]] || { echo "error: '$version' is not a version name" >&2; exit 2; }
if [[ $mode == list && -n $version ]]; then
  echo "error: --list does not take a version argument" >&2
  exit 2
fi

kubectl get nodes -o name | grep -q "^node/$NODE_PREFIX" || { echo "error: not connected to the $NODE_PREFIX cluster" >&2; exit 1; }

drop_affinity=true
drop_source=false
case $mode in
  list)
    command='"sh","-c","ls -lh /backups && echo && df -h /backups | tail -1"'
    drop_source=true
    job_prefix="hub-db-list"
    ;;
  verify)
    args=("python3" "/scripts/backup_hub_db.py" "verify")
    [[ -n $version ]] && args+=("$version")
    command=$(python3 -c 'import json, sys; print(",".join(json.dumps(a) for a in sys.argv[1:]))' "${args[@]}")
    drop_source=true
    job_prefix="hub-db-verify"
    ;;
  restore)
    # Refuse if ArgoCD automated sync is still enabled on jupyter (selfHeal
    # would scale deploy/hub back to 1 mid-restore).
    argo_auto=$(kubectl -n "$ARGO_NAMESPACE" get application.argoproj.io jupyter -o jsonpath='{.spec.syncPolicy.automated}' 2>/dev/null || true)
    if [[ -n $argo_auto && $argo_auto != "null" && $argo_auto != "{}" ]]; then
      echo "error: ArgoCD Application/$ARGO_NAMESPACE/jupyter still has automated sync enabled ($argo_auto)." >&2
      echo "Pause automated sync on apps and jupyter first so ArgoCD selfHeal does not restart deploy/hub mid-restore." >&2
      exit 1
    fi
    replicas=$(kubectl -n "$NAMESPACE" get deploy hub -o jsonpath='{.spec.replicas}')
    if [[ ${replicas:-1} -ne 0 ]]; then
      echo "error: deploy/$NAMESPACE/hub has spec.replicas=${replicas:-1}; scale it to 0 first." >&2
      exit 1
    fi
    running_hub=$(kubectl -n "$NAMESPACE" get pods -l app=jupyterhub,component=hub -o json | python3 -c '
import json, sys
for pod in json.load(sys.stdin)["items"]:
    if pod.get("status", {}).get("phase") not in ("Succeeded", "Failed"):
        print(pod["metadata"]["name"])')
    if [[ -n $running_hub ]]; then
      echo -e "error: Hub pod(s) still running:\n$running_hub\nWait for termination before restoring." >&2
      exit 1
    fi
    args=("python3" "/scripts/backup_hub_db.py" "restore")
    [[ -n $version ]] && args+=("$version")
    command=$(python3 -c 'import json, sys; print(",".join(json.dumps(a) for a in sys.argv[1:]))' "${args[@]}")
    job_prefix="hub-db-restore"
    ;;
esac

job=${job_prefix}-$(date +%s)
kubectl -n "$NAMESPACE" get cronjob hub-db-backup -o json | python3 -c '
import json, sys
job_name, cmd_items, timeout, drop_aff, drop_src = sys.argv[1:6]
template = json.load(sys.stdin)["spec"]["jobTemplate"]["spec"]
pod_spec = template["template"]["spec"]
pod_spec["containers"][0]["command"] = json.loads("[" + cmd_items + "]")
if drop_aff == "true":
    pod_spec.pop("affinity", None)
if drop_src == "true":
    pod_spec["volumes"] = [v for v in pod_spec.get("volumes", []) if v.get("name") != "hub-db"]
    pod_spec["containers"][0]["volumeMounts"] = [
        m for m in pod_spec["containers"][0].get("volumeMounts", []) if m.get("name") != "hub-db"
    ]
template["backoffLimit"] = 0
template["activeDeadlineSeconds"] = int(timeout)
template["ttlSecondsAfterFinished"] = 86400
print(json.dumps({"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": job_name}, "spec": template}))
' "$job" "$command" "$TIMEOUT" "$drop_affinity" "$drop_source" | kubectl -n "$NAMESPACE" create -f - >&2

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
  echo "error: Job $job did not complete." >&2
  exit 1
fi
if [[ $mode == restore ]]; then
  echo "Hub DB restore finished. Scale deploy/hub back to 1 and re-enable ArgoCD auto-sync on apps."
fi
