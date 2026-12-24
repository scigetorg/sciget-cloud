#!/usr/bin/env bash
# Run the server and watch the audit volume.
# Postgres drops log lines when the log volume is full, so a session could hide
# its queries by filling it. The server therefore stops while there should still
# be room for what is written until it has stopped, and also when its log
# collector reports a failed write.
set -Eeuo pipefail
audit=/var/log/tre-audit
limit=90
# One failed check may be a storage glitch, which must not end every session.
max_unread=3

# Sets `used` to the percentage, or to nothing without an answer within 3 s.
# Does not wait for df, which a storage fault can make impossible to kill.
measure() {
  used=""
  { read -r -t 3 _ && read -r -t 3 used; } < <(exec df --output=pcent "$audit" 2>/dev/null) || used=""
  used=${used%\%}
  [[ "$used" =~ ^[0-9]+$ ]] || used=""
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

# Fast shutdown for at most 5 s. The container ends with this script.
stop_server() {
  kill -INT "$server" 2>/dev/null || true
  for _ in {1..25}; do kill -0 "$server" 2>/dev/null || exit 1; sleep 0.2; done
  kill -KILL "$server" 2>/dev/null || true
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
  sleep 2 &
  # Returns early when the server ends or a signal arrives.
  wait -n "$server" "$!" || true
done
wait "$server"
