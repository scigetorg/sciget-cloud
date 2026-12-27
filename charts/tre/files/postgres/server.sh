#!/usr/bin/env bash
# Run the server and watch the audit volume.
# Postgres drops log lines when the log volume is full, so a session could hide
# its queries by filling it. The server therefore stops while there should still
# be room for what is written until it has stopped, and also when its log
# collector reports a failed write.
# It also watches the shared catalogs, on the data volume, which a session can
# grow by changing its own role, or with a GRANT that is refused or grants nothing.
# Postgres has no privilege that forbids it. When they have grown, every research
# session ends. None can log in after a start until it is known that they have not.
set -Eeuo pipefail
# A crashing backend must not write a core file to the data volume.
ulimit -c 0
audit=/var/log/tre-audit
limit=90
# One failed check may be a storage glitch, which must not end every session.
max_unread=3
scripts=/opt/tre-postgres
cluster=/var/lib/postgresql/data/pgdata
# In MiB above the base. A session in normal use adds less than 1 KiB.
catalog_growth=64
# In MiB above the base. A cleanup that leaves as much has not given the space back: it may leave up to
# 256 KiB in each of the 11 tables and of their 30 indexes, see shared_catalogs. Also the limit at a start.
catalog_left=12
# In seconds. The longest pause between two tries of a cleanup, and how long each script may take.
catalog_pause=60
sql_limit=10
# The saved state, see read_state. Not in the directory of the cluster, which belongs to Postgres.
catalog_state=/var/lib/postgresql/data/tre-catalog-base
# pg_hba.conf includes this file. While it is not there, Postgres refuses every research session.
let_in=/var/run/postgresql/pg_hba_sessions.conf
# In seconds, for a stop that is not urgent. A pod gets 120 until it is killed, see templates/postgres.yaml.
patience=110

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

# Runs a file as the superuser and prints its output and errors.
run_sql() {
  timeout --kill-after=1 "$sql_limit" psql --no-psqlrc --quiet --tuples-only --no-align --set=ON_ERROR_STOP=1 \
    --host=/var/run/postgresql --username=postgres --dbname=tre --file="$scripts/$1" 2>&1
}

# The session roles with ALTER, GRANT or REVOKE in a statement in the newest of the audit log, most often
# first. The server puts a tab before every line that continues a record. A failed login
# has a name that its sender chose, which has no room for all that is asked for here.
who_changed() {
  local files names
  mapfile -t files < <(ls -t "$audit"/audit-*.log 2>/dev/null | head -n 2)
  names=$(timeout 10 awk '
    /^time=/ { who = / role=tre_s_[0-9a-f_]+ db=tre client=[^ ]+ LOG:  (statement|execute)/ ? substr($7, 6) : "" }
    who && tolower($0) ~ /alter|grant|revoke/ { count[who]++ }
    END { for (who in count) print count[who], who }' "${files[@]}" /dev/null |
    sort -rn | awk 'NR <= 5 { printf " %s", $2 }') || true
  echo "${names:- nobody}"
}

# Prints the MiB of the relations in shared_catalogs. Their files have other names after a
# VACUUM FULL or a REINDEX. The map of the cluster has them: a magic number, how many pairs, and
# each pair of an OID and a name. Fails when a file is missing, so a total never lacks one.
catalog_size() {
  local map=() node=() files=() total oid _ i
  shopt -s nullglob
  read -r -d '' -a map < <(od -An -v -tu4 "$cluster/global/pg_filenode.map") || true
  [ "${map[0]:-}" = 5842711 ] || return 1
  for ((i = 0; i < map[1]; i++)); do node[map[2 + 2 * i]]=${map[3 + 2 * i]}; done
  while read -r oid _; do
    [ "$oid" != "#" ] || continue
    [ -n "${node[oid]:-}" ] || return 1
    i=$cluster/global/${node[oid]}
    files+=("$i" "$i".* "${i}"_*)
  done < "$scripts/shared_catalogs"
  total=$(du -cm "${files[@]}") || return 1
  total=${total##*$'\n'}
  echo "${total%%[[:blank:]]*}"
}

# Sets `size` to these MiB, and fails without an answer within 5 s.
measure_catalogs() {
  size=""
  { read -r -t 5 size && read -r -t 5 _; } < <(exec 2>/dev/null; catalog_size && echo done) || size=""
  [[ "$size" =~ ^[0-9]+$ ]]
}

# Sets the state: `base`, the smallest size so far in MiB, and `due`, which is empty or "due" while a
# cleanup is. The file has both in one line. Fails, and sets nothing, unless it is that line to the last
# byte. One that is missing, cut off or from an earlier chart is no state, and a cleanup must come first.
read_state() {
  local text="" re='^tre-catalogs-1 base=([1-9][0-9]{0,6}) cleanup=(done|due)'$'\n''$'
  # It ends at the end of the file, which is no success. It is one when there is a zero byte.
  if { IFS= read -r -d '' text < "$catalog_state"; } 2>/dev/null || [[ ! "$text" =~ $re ]]; then return 1; fi
  base=${BASH_REMATCH[1]} due=${BASH_REMATCH[2]#done} saved=${text%$'\n'}
}

# Replaces the saved state, unless it is this one already. Until the rename, and when anything fails, the
# earlier one stays, and is never removed. It has no lower base, but it can lack that a cleanup is due:
# a start finds that by the size. `saved` is what is known to be on the disk.
save_state() {
  local state="tre-catalogs-1 base=$base cleanup=${due:-done}"
  [ "$state" != "$saved" ] || return 0
  saved=""
  if { printf '%s\n' "$state" > "$catalog_state.new" && timeout 5 sync "$catalog_state.new" &&
    mv -T "$catalog_state.new" "$catalog_state" && timeout 5 sync "${catalog_state%/*}"; } 2>/dev/null; then
    saved=$state told=""
    return 0
  fi
  say_once "the state of the shared catalogs could not be saved, trying again"
  return 1
}

say_once() {
  [ "$told" = "$1" ] || say "$1"
  told=$1
}

# Lets research sessions log in, once after each start. Not while Postgres still starts: a signal could end it.
open_sessions() {
  pg_isready --quiet --host=/var/run/postgresql || return 0
  if { ln -sf "$scripts/pg_hba_sessions.conf" "$let_in" && kill -HUP "$server"; } 2>/dev/null; then
    limit_now=$catalog_growth
    echo "the shared catalogs have $size MiB, with a base of $base MiB. Research sessions can log in" >&2
  else
    say_once "the shared catalogs are in order, but research sessions could not be let in, trying again"
  fi
}

# Apart from the checks of the audit volume, so that it cannot delay them.
watch_catalogs() {
  local size base="" due="" saved="" told="" unread=0 why="" pause=1 again=0 answer ended watch=$BASHPID
  # Until the sessions are let in, less is enough for a cleanup. So one that was due is not forgotten
  # when that could not be saved: it is, unless the size is what a cleanup may leave.
  local limit_now=$catalog_left
  # Not for a command in a subshell, whose failure is dealt with here.
  trap '[ "$BASHPID" != "$watch" ] || say "the watch over the shared catalogs failed in line $LINENO"' ERR
  if ! read_state; then
    # What has grown before now is not known. What a cleanup leaves is in use.
    due=due why="there is no valid saved state of the shared catalogs"
  elif [ -n "$due" ]; then
    why="a cleanup of the shared catalogs was not finished"
  fi
  while sleep 1 2>/dev/null && kill -0 "$server" 2>/dev/null; do
    # Once due, it is done, whatever the size is as the first sessions end.
    if [ -z "$due" ]; then
      if ! measure_catalogs; then
        unread=$((unread + 1))
        [ $((unread % 60)) -ne 3 ] || say "the size of the shared catalogs cannot be read"
        continue
      fi
      unread=0
      [ "$size" -ge "$base" ] || base=$size
      if [ $((size - base)) -lt "$limit_now" ]; then
        save_state || true
        [ "$limit_now" = "$catalog_growth" ] || open_sessions
        continue
      fi
      why="the shared catalogs grew from $base to $size MiB (limit $limit_now more)"
      due=due pause=1 again=0
    fi
    [ -z "$base" ] || save_state || true
    # Not while it starts, recovers or stops, when it has no sessions.
    pg_isready --quiet --host=/var/run/postgresql || continue
    if ! answer=$(run_sql end_sessions.sql); then
      say "$why, and the research sessions could not all be ended, trying again: ${answer//$'\n'/ }"
      continue
    fi
    # While the cleanup fails, the sessions end every second, and only the cleanup waits.
    now_cs
    if [ "$REPLY" -lt "$again" ]; then
      [ "$answer" = 0 ] || say "the cleanup of the shared catalogs waits. Ended the research sessions that began meanwhile, $answer roles or more"
      continue
    fi
    ended="$why. Ended every research session, $answer roles."
    # What decides is the size. The script also fails when it finds that it had to leave old versions, which
    # matters without a base. The base never goes up, or it would with each cleanup that leaves something.
    if ! answer=$(run_sql reclaim_catalogs.sql); then :
    elif ! measure_catalogs; then answer="their size cannot be read"
    elif [ -n "$base" ] && [ $((size - base)) -ge "$catalog_left" ]; then
      answer="$size MiB are left, with a base of $base MiB"
    else
      if [ -z "$base" ] || [ "$size" -lt "$base" ]; then base=$size; fi
      due=""
      save_state || { due=due answer="their state cannot be saved"; }
    fi
    if [ -n "$due" ]; then
      ended+=" The cleanup failed. It is tried again in $pause s, and they end every second until then: ${answer//$'\n'/ }."
    fi
    say "$ended These ran ALTER, GRANT or REVOKE, which is only a hint:$(who_changed)" &
    [ -n "$due" ] || continue
    now_cs
    again=$((REPLY + pause * 100))
    pause=$((pause * 2 < catalog_pause ? pause * 2 : catalog_pause))
  done
}

# Fast shutdown for at most this many seconds. The container ends with this script.
stop_server() {
  local deadline left timer
  kill -INT "$server" 2>/dev/null || true
  now_cs
  deadline=$((REPLY + $1 * 100))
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
# From an earlier start of the container in the same pod. Before the server can be reached.
rm -f "$let_in"
postgres -c config_file=/etc/tre-postgres/postgresql.conf 2> >(pass_stderr_on) &
server=$!
watch_catalogs &
catalogs=$!
trap 'kill "$catalogs" 2>/dev/null || true' EXIT
# SIGINT is Postgres's fast shutdown: it ends every connection.
trap 'kill -INT "$server" 2>/dev/null || true' TERM INT
unread=0
while kill -0 "$server" 2>/dev/null; do
  # It ends only after the server. Without it, nothing limits what sessions write there.
  if ! kill -0 "$catalogs" 2>/dev/null; then
    status=0
    wait "$catalogs" || status=$?
    say "stopping: the watch over the shared catalogs ended with status $status"
    # The sessions end at once. What can take long is to write the checkpoint, and nothing calls for a crash.
    stop_server "$patience"
  fi
  if [ -n "$write_failed" ]; then
    say "stopping: the audit log could not be written"
    stop_server 5
  fi
  measure
  if [ -z "$used" ]; then
    unread=$((unread + 1))
    say "the audit volume does not answer ($unread of $max_unread)"
    [ "$unread" -lt "$max_unread" ] || stop_server 5
  elif [ "$used" -ge "$limit" ]; then
    say "stopping: the audit volume is $used% full (limit $limit%)"
    stop_server 5
  else
    unread=0
  fi
  sleep 2 2>/dev/null &
  tick=$!
  # Returns early when the server or the watch ends, or a signal arrives.
  wait -n "$server" "$catalogs" "$tick" || true
  kill "$tick" 2>/dev/null || true
  wait "$tick" 2>/dev/null || true
done
wait "$server"
