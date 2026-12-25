#!/usr/bin/env bash
# One dump of the records. It gets its name only after it was read back whole and its bytes
# are on the disk, and its note only after that. docs/tre-airlock.md, "Keep and back up".
set -Eeuo pipefail
umask 077
export LC_ALL=C

if [[ ! ${PGPASSWORD:-} =~ ^[[:graph:]]{32,}$ ]]; then
  echo "PGPASSWORD must have at least 32 characters and no space or line break" >&2
  exit 1
fi

cd /backup
# One at a time on this volume, whoever started it: the CronJob, or an operator by hand.
exec 9>>lock
flock 9

query() { psql --no-psqlrc --quiet --tuples-only --no-align --set=ON_ERROR_STOP=1 "$@"; }
space() { df --output=avail --block-size=1 . | tail -n 1; }

# The verified dumps, the oldest first.
dumps() {
  local name
  for name in airlock-*.dump; do
    [[ ! $name =~ ^airlock-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{64}\.dump$ ]] || printf '%s\n' "$name"
  done
}

rm -f new.tmp
facts=$(query --command="SELECT max(id), to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYYMMDD\"T\"HH24MISS\"Z\"'),
  pg_database_size(current_database()) FROM airlock.generation")
IFS='|' read -r generation begun size < <(printf '%s\n' "$facts")

# Room for a dump as large as the database and half as much again.
while [ "$(space)" -lt $((size * 3 / 2)) ]; do
  mapfile -t old < <(dumps)
  if [ "${#old[@]}" -le 2 ]; then
    echo "no room for a dump of $size bytes, and the last two stay: $(space) bytes are left" >&2
    exit 1
  fi
  rm -- "${old[0]}"
done

pg_dump --format=custom --file=new.tmp
# The list of contents would also come from a dump that was cut in half.
pg_restore --exit-on-error --file=/dev/null new.tmp
sha=$(sha256sum new.tmp | cut -d ' ' -f 1)
dump=airlock-$begun-$sha.dump
sync new.tmp
mv new.tmp "$dump"
sync .
query --command="SELECT airlock.note_backup(decode('$sha', 'hex'), $generation,
  '${begun:0:4}-${begun:4:2}-${begun:6:2} ${begun:9:2}:${begun:11:2}:${begun:13:2}+00')" >/dev/null

# Keep the last two, and the last one of each of the last 7 days that have one.
mapfile -t names < <(dumps)
kept=" ${names[*]: -2} "
declare -A last_of=()
for name in "${names[@]}"; do last_of[${name:8:8}]=$name; done
while IFS= read -r day; do kept+="${last_of[$day]} "; done < <(printf '%s\n' "${!last_of[@]}" | sort | tail -n 7)
for name in "${names[@]}"; do
  [[ $kept == *" $name "* ]] || rm -- "$name"
done

echo "$dump is on record. $(df --human-readable --output=avail . | tail -n 1 | tr -d ' ') left"
