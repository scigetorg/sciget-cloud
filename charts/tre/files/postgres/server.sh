#!/usr/bin/env bash
# Run the server and watch the audit volume.
# Postgres drops log lines when the log volume is full, so a session could hide
# its queries by filling it. The server therefore stops while there should still
# be room for what is written until it has stopped, and also when its log
# collector reports a failed write.
# It also watches the shared catalogs, on the data volume, which a session can
# grow by changing its own role, or with a GRANT that is refused or grants nothing.
# Postgres has no privilege that forbids it. When they have grown, every research
# session ends, and none can log in until a cleanup has given the space back. A start begins the same way.
set -Eeuo pipefail
# A crashing backend must not write a core file to the data volume.
ulimit -c 0
audit=/var/log/tre-audit
limit=90
# One failed check may be a storage glitch, which must not end every session.
max_unread=3
# So many looks, one each second, without a status of Postgres at a start.
status_limit=30
scripts=/opt/tre-postgres
config=/etc/tre-postgres
cluster=/var/lib/postgresql/data/pgdata
lock_file=/var/lib/postgresql/data/pgdata.lock
# Of this pod. Only this script and Postgres write here.
run=/var/run/postgresql
# In MiB above the base. A session in normal use adds less than 1 KiB.
catalog_growth=64
# In MiB above the base. A cleanup that leaves as much has not given the space back: it may leave up to
# 256 KiB in each of the 11 tables and of their 30 indexes, see shared_catalogs.
catalog_left=12
# In seconds. The longest pause between two tries of a cleanup, and how long the script that ends the
# sessions may take. The cleanup has a limit for each of its statements, see reclaim_catalogs.sql.
catalog_pause=60
sql_limit=10
# In seconds. How often a login shows that research sessions can log in. Each leaves a line in the audit log.
door_pause=60
# In seconds. How long to try to shut them out before the server stops instead. The last look can take 4 more.
door_limit=5
# The rules for logins that Postgres reads: a checked copy, so that a change of the ConfigMap has no effect
# before the pod restarts. They include the door, which has the rule for research sessions. Without that
# file, Postgres refuses them all.
hba=$run/pg_hba.conf
rule=$run/sessions.rule
door=$run/pg_hba_sessions.conf
proc=/proc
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
  exec {fd}< <(exec df --output=pcent "$audit" 2>/dev/null {lock}>&-)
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

say() { echo "${*%.}, see docs/tre-hub.md" >&2; }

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

# Runs a file as the superuser, for at most this many seconds, and sets `answer` to its output and errors. The
# audit log gets its statements in full the first time that it runs in a cleanup. The same ones again would fill
# the log, so a later run leaves only its connection and its error. The first command of each file says "begun".
# Without it, psql had no connection or could not open the file: no statement has run, and the run does not count.
run_sql() {
  local status=0 options=""
  [[ "$logged" != *"$1"* ]] || options="-c log_statement=none -c auto_explain.log_min_duration=-1"
  answer=$(PGOPTIONS=$options timeout --kill-after=1 "$2" psql --no-psqlrc --quiet --tuples-only --no-align \
    --set=ON_ERROR_STOP=1 --host=/var/run/postgresql --username=postgres --dbname=tre \
    --file="$scripts/$1" 2>&1) || status=$?
  if [[ "$answer" == begun* ]]; then
    [ -n "$options" ] || logged+=" $1"
    answer=${answer#begun}
    answer=${answer#$'\n'}
  fi
  return "$status"
}

# The roles of sessions and runs with ALTER, GRANT or REVOKE in a statement in the newest of the audit log, most often
# first. The server puts a tab before every line that continues a record. A failed login
# has a name that its sender chose, which has no room for all that is asked for here.
who_changed() {
  local files names
  mapfile -t files < <(ls -t "$audit"/audit-*.log 2>/dev/null | head -n 2)
  names=$(timeout 10 awk -v sent=" role=${roles#^}[0-9a-f_]+ db=tre client=[^ ]+ LOG:  (statement|execute)" '
    /^time=/ { who = $0 ~ sent ? substr($7, 6) : "" }
    who && tolower($0) ~ /alter|grant|revoke/ { count[who]++ }
    END { for (who in count) print count[who], who }' "${files[@]}" /dev/null |
    sort -rn | awk 'NR <= 5 { printf " %s", $2 }') || true
  echo "${names:- nobody}"
}

# Prints the MiB of the relations in shared_catalogs. Their files have other names after a
# VACUUM FULL or a REINDEX. The map of the cluster has them: a magic number, how many pairs, and
# each pair of an OID and a name. Fails when a file is missing or the list is not whole, so a
# total never lacks one.
catalog_size() {
  local map=() node=() files=() total oids oid i
  shopt -s nullglob
  oids=$(awk -f "$scripts/list_catalogs.awk" "$scripts/shared_catalogs") && [ -n "$oids" ] || return 1
  read -r -d '' -a map < <(od -An -v -tu4 "$cluster/global/pg_filenode.map") || true
  [ "${map[0]:-}" = 5842711 ] || return 1
  for ((i = 0; i < map[1]; i++)); do node[map[2 + 2 * i]]=${map[3 + 2 * i]}; done
  for oid in ${oids//,/ }; do
    [ -n "${node[oid]:-}" ] || return 1
    i=$cluster/global/${node[oid]}
    files+=("$i" "$i".* "${i}"_*)
  done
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

# Whether the copy of pg_hba.conf leaves the rule for research sessions to the door. During an upgrade it can be
# the one of an earlier chart, which has the rule itself, because it is in another ConfigMap than this script.
has_door() {
  awk -v door="$door" -v roles="${roles#^}" '
    /^[[:blank:]]*(#|$)/ { next }
    $1 == "include_if_exists" && $2 == door { found = 1; next }
    $1 ~ /^(include|@)/ || (($3 ~ /tre_reader|tre_run_writer|all|\// || $3 ~ roles) && $NF != "reject") { other = 1 }
    END { exit !(found && !other) }' "$hba"
}

# Postgres does not start when a killed server left a lock file with the number of a process that exists. In a
# container that is often another one, because probes take numbers too. This is the test of Postgres itself, done
# right for a number that was used again: no process here is a Postgres. When one is, or none can be seen, the
# files stay, and Postgres decides. Neither shows a Postgres in another pod. That is what lock_file is for.
remove_stale_locks() {
  local comm name seen=""
  for comm in "$proc"/[0-9]*/comm; do
    { read -r name < "$comm"; } 2>/dev/null || continue
    [ "$name" != postgres ] || return 0
    seen=yes
  done
  [ -z "$seen" ] || rm -f "$cluster/postmaster.pid" "$run/.s.PGSQL.5432.lock"
}

# Sets `seen` to what the rules that Postgres has loaded do with a research session: open, shut, or nothing when
# that cannot be told. It is "down" while Postgres lets nobody in, because it starts, recovers or stops. Postgres keeps its earlier rules when it cannot read the new ones, and does not tell, so
# only a login shows it. One of the role tre_reader falls under the same rule. It has no password, and gets as
# far as being asked for it.
look_at_door() {
  seen=$(LC_ALL=C PGCONNECT_TIMEOUT=2 timeout --kill-after=1 3 psql --no-psqlrc --no-password --command='' \
    "host=localhost port=5432 dbname=tre user=tre_reader sslmode=require" 2>&1) || true
  case "$seen" in
    *"no password supplied"*) seen=open ;;
    *"pg_hba.conf rejects connection"*) seen=shut ;;
    *"the database system is "*) seen=down ;;
    *) seen="" ;;
  esac
}

# Shuts the door, and succeeds when a login shows it. Tries for door_limit, because each second with an open door
# lets sessions in. The ones that are there must not write for longer meanwhile. Empties `gone` when a login shows
# that the door was open. No answer shows nothing, and is no reason to disable a role that the hub has just made.
shut_door() {
  local removed until
  now_cs
  until=$((REPLY + door_limit * 100))
  while true; do
    # While the file is there, any reload can open the door, whatever a login shows now.
    removed=yes
    rm -f "$door" 2>/dev/null || removed=""
    look_at_door
    [ -z "$removed" ] || [ "$seen" != shut ] || return 0
    [ "$seen" != down ] || return 1
    [ "$seen" != open ] || gone=""
    end_late_logins
    now_cs
    [ "$REPLY" -lt "$until" ] || return 1
    if ! kill -HUP "$server" 2>/dev/null; then
      seen=down
      return 1
    fi
    sleep 0.2 2>/dev/null || return 1
  done
}

# Opens the door, and succeeds when a login shows it. Sets `moved` when it was not so before.
open_door() {
  local try
  moved=""
  cmp -s "$rule" "$door" || { cp "$rule" "$door.new" 2>/dev/null && mv "$door.new" "$door"; } || return 1
  look_at_door
  for try in 1 2 3; do
    [ "$seen" != open ] || return 0
    [ "$try" = 1 ] || [ -n "$seen" ] || return 1
    moved=yes
    kill -HUP "$server" 2>/dev/null && sleep 0.2 2>/dev/null || return 1
    look_at_door
  done
  [ "$seen" = open ]
}

# Sets `rest` to the next pause after a failure: 1, 2, 4 and so on, in seconds.
longer() { rest=$((rest * 2 < catalog_pause ? rest * 2 : catalog_pause)); }

# While no cleanup is due, research sessions must be able to log in. Opens the door, and looks again from time to
# time: any later reload could have lost the rule, which only keeps them out.
keep_door_open() {
  now_cs
  [ "$REPLY" -ge "$again" ] || return 0
  if ! open_door; then
    [ "$rest" -lt 4 ] || say "no login shows that research sessions can log in: Postgres did not load the rule for them, or did not answer. Trying again in $rest s"
    now_cs
    again=$((REPLY + rest * 100))
    longer
    return 0
  fi
  if [ -z "$opened" ]; then
    echo "research sessions can log in. The base of the shared catalogs is $base MiB" >&2
  elif [ -n "$moved" ]; then
    say "a login did not show that research sessions can log in. The rule for them is loaded again, and they can"
  fi
  now_cs
  opened=yes rest=1 again=$((REPLY + door_pause * 100))
}

# Whether Postgres has accepted connections since this start, by what it writes into its file. A connection would be
# in the audit log. The file decides only about the start, which has the door shut before Postgres runs. Later it may
# not be readable while Postgres lets sessions in, so then only a login shows that it does not.
has_started() {
  local lines=()
  [ -z "$started" ] || return 0
  { mapfile -t lines < "$cluster/postmaster.pid"; } 2>/dev/null
  if [[ "${lines[7]:-}" == ready* ]]; then
    started=yes
    return 0
  fi
  # Postgres writes its status there within moments, and "starting" for as long as it recovers. Without any, this
  # would wait for good and say nothing. So it says it, once.
  if [ -z "${lines[7]:-}" ]; then
    silent=$((silent + 1))
    [ "$silent" != "$status_limit" ] || say "no research session can log in: $cluster/postmaster.pid cannot be read or has no status, so nothing shows that Postgres has started, and the cleanup of the shared catalogs waits for that"
  fi
  return 1
}

# Whether the process of this file is a research session or a run. Its name has the role.
is_session() {
  local title=""
  { IFS= read -r -d '' title < "$1" || [ -n "$title" ]; } 2>/dev/null || return 1
  [[ "$title" == "postgres: "* && "${title#postgres: }" =~ $roles && "$title" != *" authentication"* ]]
}

# Ends the logins that Postgres let in before the door was shut and that appear only now, which can take minutes.
# Their processes have the name of the role before pg_stat_activity does. One that is still at "authentication" can
# be refused yet. This is for every second, so it asks no database and leaves nothing in the audit log.
# The name is read again just before the signal. What remains: the session can end between the two, and its number
# go to a new process at that moment. That one then gets the signal. If it is a connection to Postgres, it ends.
end_late_logins() {
  local file pid
  for file in "$proc"/[0-9]*/cmdline; do
    is_session "$file" || continue
    pid=${file%/cmdline}
    pid=${pid##*/}
    ! is_session "$file" || kill -TERM "$pid" 2>/dev/null || true
  done
}

# One try to clean up, at a start and when the catalogs have grown: shut the door, end the sessions, clean up,
# and see what is left. Only a success ends with `due` empty, and only then does the door open. A failure of any
# step has a pause after it, and one line in the pod log. A cleanup can fail for days, while a load is open.
clean_up() {
  local answer="" failed=""
  now_cs
  if [ "$REPLY" -lt "$again" ]; then
    end_late_logins
    return 0
  fi
  has_started || return 0
  opened=""
  if ! shut_door; then
    # It starts, recovers or stops, and has no sessions.
    [ "$seen" != down ] || return 0
    # No pause here: Postgres would let sessions in during it. The main loop stops the server when this ends, and
    # the next start has the door shut before Postgres runs.
    say "$why, but no login shows that new research sessions are refused. So the server must stop"
    exit 1
  fi
  # Also at a start, when none is connected: this disables the roles, and the cleanup then takes the settings
  # away that they had made. Or these would be in the base, and more with each restart. Once is enough until a
  # login shows an open door: a role that the hub makes later cannot have logged in.
  if [ -z "$gone" ]; then
    if ! run_sql end_sessions.sql "$sql_limit"; then
      failed="the research sessions could not all be ended: ${answer//$'\n'/ }"
    else
      gone=$answer
    fi
  fi
  if [ -n "$failed" ]; then
    say "$why, but $failed. Trying again in $rest s"
  else
    measure_catalogs || size=0
    [[ "$logged" == *reclaim_catalogs.sql* ]] ||
      echo "no research session can log in until the shared catalogs are cleaned up. They have $size MiB now" >&2
    # The script fails when it finds that it had to leave old versions. Beyond that, the size decides.
    # This limit is more than all statements may take together. It is for a server that does not answer.
    if ! run_sql reclaim_catalogs.sql $((600 + 4 * size)); then failed=yes
    elif ! measure_catalogs; then failed=yes answer="their size cannot be read"
    elif [ -n "$base" ] && [ $((size - base)) -ge "$catalog_left" ]; then
      failed=yes answer="$size MiB are left, with a base of $base MiB"
    fi
    answer="$why. Ended every research session, $gone roles.${failed:+ The cleanup failed. It is tried again in $rest s, and nobody can log in until it succeeds: ${answer//$'\n'/ }.}"
    if [ -z "$base" ]; then
      say "$answer"
    else
      say "$answer These ran ALTER, GRANT or REVOKE, which is only a hint:$(who_changed)" &
    fi
  fi
  if [ -n "$failed" ]; then
    now_cs
    again=$((REPLY + rest * 100))
    longer
  else
    base=${base:-$size} due="" gone="" logged="" again=0 rest=1
  fi
}

# Apart from the checks of the audit volume, so that it cannot delay them.
watch_catalogs() {
  # A cleanup is due at the start. The restart has ended every transaction, so what is left then is the base for
  # as long as this runs.
  local size base="" due=due why="the database has started, and the shared catalogs are cleaned up first"
  local started="" opened="" seen="" moved="" gone="" logged="" unread=0 silent=0 rest=1 again=0 watch=$BASHPID
  # Not for a command in a subshell, whose failure is dealt with here.
  trap '[ "$BASHPID" != "$watch" ] || say "the watch over the shared catalogs failed in line $LINENO"' ERR
  # Postgres and the main loop have it.
  exec {lock}>&-
  while sleep 1 2>/dev/null && kill -0 "$server" 2>/dev/null; do
    # Once due, it is done, whatever the size is as the first sessions end.
    if [ -z "$due" ]; then
      if ! measure_catalogs; then
        unread=$((unread + 1))
        [ $((unread % 60)) -ne 3 ] || say "the size of the shared catalogs cannot be read"
      else
        unread=0
        if [ $((size - base)) -ge "$catalog_growth" ]; then
          why="the shared catalogs grew from $base to $size MiB (limit $catalog_growth more)"
          due=due gone="" logged="" rest=1 again=0
        fi
      fi
    fi
    [ -z "$due" ] || clean_up
    [ -n "$due" ] || keep_door_open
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

# Two containers with the same volume can run at the same time when a pod is deleted by force. They are on one
# node then, and this lock holds between them. Postgres inherits it, so it ends with the last of its processes.
exec {lock}>>"$lock_file"
locked=0
flock --nonblock "$lock" || locked=$?
# Another container has it. With any other status, flock could not lock at all, and it has written why.
if [ "$locked" -eq 1 ]; then
  say "another container still has the data volume, waiting for its end"
  locked=0
  flock --timeout 130 "$lock" || locked=$?
  if [ "$locked" -eq 1 ]; then
    say "not started: another container still has the data volume"
    exit 1
  fi
fi
if [ "$locked" -ne 0 ]; then
  say "not started: the data volume cannot be locked, flock ended with status $locked. Its file system must support locks"
  exit 1
fi
measure
if [ "${used:-100}" -ge "$limit" ]; then
  say "not started: the audit volume is ${used:-?}% full (limit $limit%)"
  exit 1
fi
if ! roles=$(awk -f "$scripts/list_roles.awk" "$scripts/session_roles"); then
  say "not started: the list of the session roles is not whole"
  exit 1
fi
write_failed=""
trap 'write_failed=yes' USR1
# From an earlier start of the container in the same pod. Before the server can be reached.
rm -f "$door"
if ! cp "$config/postgresql.conf" "$config/pg_hba.conf" "$run/" || ! cp "$scripts/pg_hba_sessions.conf" "$rule" || ! has_door; then
  say "not started: pg_hba.conf is not the one for this script, which must include $door and have no rule for research sessions itself. During an upgrade, it comes within minutes"
  exit 1
fi
remove_stale_locks
postgres -c config_file="$run/postgresql.conf" -c hba_file="$hba" 2> >(pass_stderr_on) &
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
