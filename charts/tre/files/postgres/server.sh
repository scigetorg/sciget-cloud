#!/usr/bin/env bash
# Run the server and watch the audit volume.
# Postgres drops log lines when the log volume is full, so a session could hide
# its queries by filling it. The server therefore stops while there should still
# be room for what is written until it has stopped, and also when its log
# collector reports a failed write.
# It also watches the shared catalogs, on the data volume, which a session can
# grow by changing its own role. Postgres has no privilege that forbids it. When
# they have grown, every research session ends.
set -Eeuo pipefail
# A crashing backend must not write a core file to the data volume.
ulimit -c 0
audit=/var/log/tre-audit
limit=90
# One failed check may be a storage glitch, which must not end every session.
max_unread=3
# In MiB above the base. A session in normal use adds less than 1 KiB.
catalog_growth=64
# In MiB above the base. A cleanup that leaves as much has not given the space back:
# it may leave up to 1 MiB in each of the two tables and of their five indexes.
catalog_left=8
# The smallest size so far, for the next start of this script. Not in the
# directory of the cluster, which belongs to Postgres.
catalog_base=/var/lib/postgresql/data/tre-catalog-base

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

# Runs a file as the superuser and prints its output and errors, for at most $1 seconds.
run_sql() {
  timeout --kill-after=1 "$1" psql --no-psqlrc --quiet --tuples-only --no-align --set=ON_ERROR_STOP=1 \
    --host=/var/run/postgresql --username=postgres --dbname=tre --file="/opt/tre-postgres/$2" 2>&1
}

# The session roles with ALTER in a statement in the newest of the audit log, most often
# first. The server puts a tab before every line that continues a record. A failed login
# has a name that its sender chose, which has no room for all that is asked for here.
who_ran_alter() {
  local files names
  mapfile -t files < <(ls -t "$audit"/audit-*.log 2>/dev/null | head -n 2)
  names=$(timeout 10 awk '
    /^time=/ { who = / role=tre_s_[0-9a-f_]+ db=tre client=[^ ]+ LOG:  (statement|execute)/ ? substr($7, 6) : "" }
    who && tolower($0) ~ /alter/ { count[who]++ }
    END { for (who in count) print count[who], who }' "${files[@]}" /dev/null |
    sort -rn | awk 'NR <= 5 { printf " %s", $2 }') || true
  echo "${names:- nobody}"
}

# Sets `size` to the MiB of the shared catalogs, and fails without an answer within 5 s.
# When du fails, it may have left out a file, so its total does not count.
measure_catalogs() {
  size=""
  { read -r -t 5 size _ && read -r -t 5 _; } < <(exec 2>/dev/null; du -sm /var/lib/postgresql/data/pgdata/global && echo done) || size=""
  [[ "$size" =~ ^[0-9]+$ ]]
}

# Keeps the base for the next start. `saved` is what the file has.
save_base() {
  { echo "$base" > "$catalog_base.new" && mv "$catalog_base.new" "$catalog_base"; } 2>/dev/null && saved=$base
}

# Makes `size` the base, here and for the next start.
set_base() {
  base=$size
  save_base || say "the size of the shared catalogs could not be saved, trying again"
}

# Apart from the checks of the audit volume, so that it cannot delay them.
watch_catalogs() {
  local size base="" saved unread=0 due="" grown pause again answer ended
  { read -r base < "$catalog_base"; } 2>/dev/null || true
  [[ "$base" =~ ^[1-9][0-9]*$ ]] || base=""
  saved=$base
  while sleep 1 2>/dev/null && kill -0 "$server" 2>/dev/null; do
    # A start with an older, larger base would not see what has grown since. Also while a cleanup is due.
    [ "$base" = "$saved" ] || save_base || true
    # Once due, it is done, whatever the size is as the first sessions end.
    if [ -z "$due" ]; then
      if ! measure_catalogs; then
        unread=$((unread + 1))
        [ $((unread % 60)) -ne 3 ] || say "the size of the shared catalogs cannot be read"
        continue
      fi
      unread=0
      if [ -z "$base" ] || [ "$size" -lt "$base" ]; then set_base; fi
      [ $((size - base)) -ge "$catalog_growth" ] || continue
      due=yes grown=$size pause=1 again=0
    fi
    # Not while it starts, recovers or stops, when it has no sessions.
    pg_isready --quiet --host=/var/run/postgresql || continue
    if ! answer=$(run_sql 10 end_sessions.sql); then
      say "the shared catalogs grew from $base to $grown MiB and the research sessions could not all be ended," \
        "trying again: ${answer//$'\n'/ }"
      continue
    fi
    # While the cleanup fails, the sessions end every second, and only the cleanup waits.
    now_cs
    if [ "$REPLY" -lt "$again" ]; then
      [ "$answer" = 0 ] || say "the cleanup of the shared catalogs waits. Ended the research sessions that began meanwhile, $answer roles or more"
      continue
    fi
    ended="the shared catalogs grew from $base to $grown MiB (limit $catalog_growth more). Ended every research session, $answer roles."
    # VACUUM succeeds also when it had to keep the old versions for an open transaction. Only the size
    # shows that. The base never goes up, or it would do so with each cleanup that leaves something.
    if ! answer=$(run_sql 10 reclaim_catalogs.sql); then :
    elif ! measure_catalogs; then answer="their size cannot be read"
    elif [ $((size - base)) -ge "$catalog_left" ]; then answer="$size MiB are left. ${answer:-No open transaction was seen}"
    else
      due=""
      [ "$size" -ge "$base" ] || set_base
    fi
    if [ -n "$due" ]; then
      ended+=" The cleanup failed. It is tried again in $pause s, and they end every second until then: ${answer//$'\n'/ }."
    fi
    say "$ended These ran ALTER, which is only a hint:$(who_ran_alter)" &
    [ -n "$due" ] || continue
    now_cs
    again=$((REPLY + pause * 100))
    pause=$((pause < 30 ? pause * 2 : 60))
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
