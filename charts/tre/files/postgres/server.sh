#!/usr/bin/env bash
# Run the server and watch the audit volume.
# Postgres drops log lines when the log volume is full, so a session could hide
# its queries by filling it. The server therefore stops while there should still
# be room for what is written until it has stopped, and also when its log
# collector reports a failed write.
# It also watches the shared catalogs, on the data volume, which a session can
# grow by changing its own role. Postgres has no privilege that forbids it.
set -Eeuo pipefail
# A crashing backend must not write a core file to the data volume.
ulimit -c 0
audit=/var/log/tre-audit
limit=90
# One failed check may be a storage glitch, which must not end every session.
max_unread=3
# In MiB. New, they take 1, and each session adds less than 1 KiB.
catalog_limit=64

# Monotonic centiseconds on Linux, wall-clock centiseconds elsewhere.
now_cs() {
  local t _
  if read -r t _ < /proc/uptime 2>/dev/null; then
    REPLY=$((10#${t/./}))
  else
    t=${EPOCHREALTIME/[.,]/}
    REPLY=$((10#${t%????}))
  fi
}

# Sets `used` to the percentage, or to nothing without an answer within 3 s.
# Does not wait for df, which a storage fault can make impossible to kill.
measure() {
  local fd df_pid rc=0 out="" nl=$'\n'
  local re="^[^${nl}]*${nl}[[:blank:]]*([0-9]+)%[[:blank:]]*${nl}?$"
  used=""
  exec {fd}< <(exec df --output=pcent "$audit" 2>/dev/null)
  df_pid=$!
  IFS= read -r -u "$fd" -t 3 -d '' out || rc=$?
  exec {fd}<&-
  if (( rc != 1 )); then
    kill -KILL "$df_pid" 2>/dev/null || true
    return 0
  fi
  if [[ "$out" =~ $re ]]; then
    used=${BASH_REMATCH[1]}
  fi
}

say() { echo "$*, see docs/tre-hub.md" >&2; }

# The collector reports a failed write only on the stderr it was started with.
pass_stderr_on() {
  local line
  while IFS= read -r line; do
    printf '%s\n' "$line" >&2
    case "$line" in
      *"could not write to log file"* | *"could not open log file"*) kill -USR1 $$ ;;
    esac
  done
}

# Apart from the checks of the audit volume, so that it cannot delay them.
watch_catalogs() {
  local size roles
  while sleep 2 2>/dev/null; do
    # Without an answer there is nothing to act on. Files may go while du looks.
    size=$(exec 2>/dev/null; du -sm /var/lib/postgresql/data/pgdata/global | cut -f1) || true
    [ "${size:-0}" -ge "$catalog_limit" ] || continue
    roles=$(psql --no-psqlrc --quiet --tuples-only --no-align --host=/var/run/postgresql \
      --username=postgres --dbname=tre --file=/opt/tre-postgres/end_self_changed.sql) ||
      say "the sessions that grow the shared catalogs could not be looked up"
    [ -z "$roles" ] || say "the shared catalogs take $size MiB (limit $catalog_limit)." \
      "Disabled the session roles that had changed themselves:" $roles
  done
}

# Fast shutdown for at most 5 s. The container ends with this script.
stop_server() {
  local deadline left timer
  kill -INT "$server" 2>/dev/null || true
  now_cs
  deadline=$((REPLY + 500))
  while kill -0 "$server" 2>/dev/null; do
    now_cs
    left=$((deadline - REPLY))
    if (( left <= 0 )); then
      kill -KILL "$server" 2>/dev/null || true
      break
    fi
    printf -v left '%d.%02d' $((left / 100)) $((left % 100))
    LC_ALL=C sleep "$left" 2>/dev/null &
    timer=$!
    wait -n "$server" "$timer" 2>/dev/null || true
    kill "$timer" 2>/dev/null || true
    wait "$timer" 2>/dev/null || true
  done
  exit 1
}

measure
if [ "${used:-100}" -ge "$limit" ]; then
  say "not started: the audit volume is ${used:-?}% full (limit $limit%)"
  exit 1
fi
write_failed=""
trap 'write_failed=yes' USR1
postgres -c config_file=/etc/tre-postgres/postgresql.conf 2> >(pass_stderr_on) &
server=$!
watch_catalogs &
catalogs=$!
trap 'kill "$catalogs" 2>/dev/null || true' EXIT
# SIGINT is Postgres's fast shutdown: it ends every connection.
trap 'kill -INT "$server" 2>/dev/null || true' TERM INT
unread=0
while kill -0 "$server" 2>/dev/null; do
  if [ -n "$write_failed" ]; then
    say "stopping: the audit log could not be written"
    stop_server
  fi
  measure
  if [ -z "$used" ]; then
    unread=$((unread + 1))
    say "the audit volume does not answer ($unread of $max_unread)"
    [ "$unread" -lt "$max_unread" ] || stop_server
  elif [ "$used" -ge "$limit" ]; then
    say "stopping: the audit volume is $used% full (limit $limit%)"
    stop_server
  else
    unread=0
  fi
  sleep 2 2>/dev/null &
  tick=$!
  # Returns early when the server ends or a signal arrives.
  wait -n "$server" "$tick" || true
  kill "$tick" 2>/dev/null || true
  wait "$tick" 2>/dev/null || true
done
wait "$server"
