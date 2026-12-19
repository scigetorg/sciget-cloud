#!/usr/bin/env bash
set -uo pipefail

failures=0

fail() {
  echo "::error::$*"
  failures=$((failures + 1))
}

note() {
  echo "==> $*"
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "Required command not found: $1"
    return 1
  fi
}

wait_for_stable_applications() {
  local timeout="${APP_HEALTH_WAIT_SECONDS:-180}"
  local interval="${APP_HEALTH_WAIT_INTERVAL_SECONDS:-5}"
  local elapsed=0
  local apps_json unhealthy out_of_sync

  while true; do
    apps_json=$(kubectl get applications.argoproj.io -n argo -o json 2>&1) || {
      fail "Could not read ArgoCD Applications: $apps_json"
      printf '%s\n' '{"items":[]}'
      return
    }

    unhealthy=$(printf '%s\n' "$apps_json" | jq -r --arg allowed "$allowed_progressing_regex" '
      .items[]
      | select(.status.health.status != "Healthy")
      | select(((.metadata.name | test($allowed)) and .status.health.status == "Progressing") | not)
      | "\(.metadata.name): health=\(.status.health.status // "unknown")"
    ')
    out_of_sync=$(printf '%s\n' "$apps_json" | jq -r --arg allowed "$allowed_out_of_sync_regex" '
      .items[]
      | select(.status.sync.status != "Synced")
      | select((.metadata.name | test($allowed)) | not)
      | "\(.metadata.name): sync=\(.status.sync.status // "unknown")"
    ')

    if [ -z "$unhealthy" ] && [ -z "$out_of_sync" ]; then
      printf '%s\n' "$apps_json"
      return
    fi

    if [ "$elapsed" -ge "$timeout" ]; then
      printf '%s\n' "$apps_json"
      return
    fi

    echo "Waiting for ArgoCD applications to settle... (${elapsed}s/${timeout}s)"
    sleep "$interval"
    elapsed=$((elapsed + interval))
  done
}

config_value() {
  local key="$1"
  sed -nE "s/.*${key}: *\\{ *client_id: *([^ }]+).*/\\1/p" config/server.yaml | head -n 1
}

urlencode() {
  python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"
}

github_authorize_ok() {
  local location="$1"
  local name="$2"
  local page title

  page=$(curl -fsSL --proto '=https' --max-time 30 "$location" 2>&1) || {
    fail "$name GitHub OAuth authorize URL was rejected or unreachable: $page"
    return
  }

  title=$(python3 - <<'PY' <<<"$page"
import re
import sys

match = re.search(r"<title>([^<]+)</title>", sys.stdin.read(), re.IGNORECASE | re.DOTALL)
print(match.group(1) if match else "")
PY
)
  # Do not use a printf|grep pipeline here. Under `set -o pipefail`, `grep -q`
  # can exit early on a match and turn a valid page into a false negative via
  # SIGPIPE from printf.
  if grep -Eqi 'Sign in to GitHub|Authorize .*application' <<<"$page"; then
    echo "$name GitHub authorize page accepted redirect URI: ${title:-ok}"
  else
    fail "$name GitHub authorize page did not look like a valid sign-in/authorize page. Title: ${title:-unknown}"
  fi
}

check_redirect() {
  local name="$1"
  local path="$2"
  local client_id="$3"
  local callback="$4"
  local headers location encoded_callback

  local timeout="${OAUTH_REDIRECT_WAIT_SECONDS:-120}"
  local interval="${OAUTH_REDIRECT_WAIT_INTERVAL_SECONDS:-5}"
  local elapsed=0

  while true; do
    headers=$(mktemp)
    if curl -sS -D "$headers" -o /dev/null --max-time 30 "https://${DOMAIN}${path}"; then
      location=$(tr -d '\r' < "$headers" | awk 'tolower($1) == "location:" {print $2; exit}')
    else
      location=""
    fi
    rm -f "$headers"

    if [ -n "$location" ]; then
      break
    fi

    if [ "$elapsed" -ge "$timeout" ]; then
      fail "$name OAuth endpoint did not return a Location header"
      return
    fi

    echo "Waiting for $name OAuth redirect... (${elapsed}s/${timeout}s)"
    sleep "$interval"
    elapsed=$((elapsed + interval))
  done

  if ! python3 - "$location" "$client_id" "$callback" <<'PY'
import sys
from urllib.parse import parse_qs, urlsplit

location, expected_client_id, expected_callback = sys.argv[1:4]
parts = urlsplit(location)
if parts.scheme != "https" or parts.hostname != "github.com" or parts.path != "/login/oauth/authorize":
    print(f"redirected somewhere other than GitHub: {location}", file=sys.stderr)
    sys.exit(1)
qs = parse_qs(parts.query)
if qs.get("client_id") != [expected_client_id]:
    print("OAuth redirect does not contain expected client_id", file=sys.stderr)
    sys.exit(1)
if qs.get("redirect_uri") != [expected_callback]:
    print(f"OAuth redirect_uri mismatch. Expected {expected_callback}", file=sys.stderr)
    sys.exit(1)
PY
  then
    fail "$name OAuth redirect validation failed"
    return
  fi
  echo "$name OAuth redirect_uri is $callback"

  github_authorize_ok "$location" "$name"
}

require_cmd kubectl
require_cmd curl
require_cmd jq
require_cmd python3

DOMAIN=${DOMAIN:-$(sed -nE 's/.*global: *\{ *domain: *([^ }]+).*/\1/p' config/server.yaml | head -n 1)}
JUPYTER_CLIENT_ID=${JUPYTER_CLIENT_ID:-$(config_value OAuth)}
GRAFANA_CLIENT_ID=${GRAFANA_CLIENT_ID:-$(config_value GrafanaGH)}

if [ -z "$DOMAIN" ]; then
  fail "Could not determine global.domain from config/server.yaml"
fi

if [ -z "$JUPYTER_CLIENT_ID" ]; then
  fail "Could not determine OAuth.client_id from config/server.yaml"
fi

if [ -z "$GRAFANA_CLIENT_ID" ]; then
  fail "Could not determine GrafanaGH.client_id from config/server.yaml"
fi

if [ "$failures" -gt 0 ]; then
  exit 1
fi

note "Checking ArgoCD application health and sync"
allowed_progressing_regex=${ALLOWED_PROGRESSING_REGEX:-'^monitoring$'}
allowed_out_of_sync_regex=${ALLOWED_OUT_OF_SYNC_REGEX:-'^monitoring$'}
apps_json=$(wait_for_stable_applications)

unhealthy=$(printf '%s\n' "$apps_json" | jq -r --arg allowed "$allowed_progressing_regex" '
  .items[]
  | select(.status.health.status != "Healthy")
  | select(((.metadata.name | test($allowed)) and .status.health.status == "Progressing") | not)
  | "\(.metadata.name): health=\(.status.health.status // "unknown")"
')
if [ -n "$unhealthy" ]; then
  fail "Unhealthy ArgoCD applications found:
$unhealthy"
else
  echo "No unexpected unhealthy ArgoCD applications"
fi

out_of_sync=$(printf '%s\n' "$apps_json" | jq -r --arg allowed "$allowed_out_of_sync_regex" '.items[] | select(.status.sync.status != "Synced") | select((.metadata.name | test($allowed)) | not) | "\(.metadata.name): sync=\(.status.sync.status // "unknown")"')
if [ -n "$out_of_sync" ]; then
  fail "Unexpected OutOfSync ArgoCD applications found:
$out_of_sync"
else
  echo "No unexpected OutOfSync ArgoCD applications"
fi

note "Checking GitHub OAuth redirects"
check_redirect "JupyterHub" "/hub/oauth_login?next=%2Fhub%2F" "$JUPYTER_CLIENT_ID" "https://${DOMAIN}/hub/oauth_callback"
check_redirect "Grafana" "/grafana/login/github" "$GRAFANA_CLIENT_ID" "https://${DOMAIN}/grafana/login/github"

if [ "$failures" -gt 0 ]; then
  echo "External access validation failed with $failures failure(s)."
  exit 1
fi

echo "External access validation passed."
