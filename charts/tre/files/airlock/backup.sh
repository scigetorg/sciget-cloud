#!/usr/bin/env bash
# One dump of the records. It gets its name only after it was read back whole and its bytes
# are on the disk, and its note only after that. docs/tre-airlock.md, "Keep and back up".
set -Eeuo pipefail
shopt -s lastpipe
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

# What a run left that was killed. It takes room.
rm -f new.tmp order.tmp
facts=$(query --command="SELECT max(id), to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYYMMDD\"T\"HH24MISS\"Z\"'),
  pg_database_size(current_database()) FROM airlock.generation")
IFS='|' read -r generation begun size <<<"$facts"

# The verified dumps, the oldest first: in the order in which they ended, which is that of the
# file `order`. The names have the database's clock, which can go back.
pattern='^airlock-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{64}\.dump$'
entries=()
names=()
declare -A listed=()
if [[ -e order || -L order ]]; then
  if [[ ! -f order || -L order ]]; then
    echo "order is not a regular file" >&2
    exit 1
  fi
  # Through cat, because mapfile takes an error while it reads for the end of the file.
  cat order | mapfile -t entries
fi
for name in "${entries[@]}"; do
  if [[ $name =~ $pattern && ! -v listed[$name] && -f $name && ! -L $name ]]; then
    names+=("$name")
    listed[$name]=1
  fi
done
# Nobody knows the place of any other dump, so no run removes it. An operator can.
for name in airlock-*.dump; do
  if [[ $name =~ $pattern && ! -v listed[$name] ]]; then
    echo "$name is not in the file order, and stays"
  fi
done

# Room for a dump as large as the database and half as much again.
while true; do
  free=$(df --output=avail --block-size=1 . | tail -n 1 | tr -d ' ')
  if [[ ! $free =~ ^[0-9]+$ ]]; then
    echo "the free space of the volume cannot be read" >&2
    exit 1
  fi
  [ "$free" -lt $((size * 3 / 2)) ] || break
  if [ "${#names[@]}" -le 2 ]; then
    echo "no room for a dump of $size bytes, and the last two stay: $free bytes are left" >&2
    exit 1
  fi
  rm -- "${names[0]}"
  names=("${names[@]:1}")
done

pg_dump --format=custom --file=new.tmp
# The list of contents would also come from a dump that was cut in half.
pg_restore --exit-on-error --file=/dev/null new.tmp
sha=$(sha256sum new.tmp | cut -d ' ' -f 1)
dump=airlock-$begun-$sha.dump
# Two dumps in one second without a change between them are the same file.
[[ -v listed[$dump] ]] || names+=("$dump")
printf '%s\n' "${names[@]}" >order.tmp
sync new.tmp order.tmp
mv order.tmp order
mv new.tmp "$dump"
sync .
query --command="SELECT airlock.note_backup(decode('$sha', 'hex'), $generation,
  '${begun:0:4}-${begun:4:2}-${begun:6:2} ${begun:9:2}:${begun:11:2}:${begun:13:2}+00')" >/dev/null

# Keep the last two, and the last one of each of 7 days: the last 7 different days in the
# order in which the dumps ended, whatever their dates are.
declare -A days=()
for ((i = ${#names[@]} - 1; i >= 0; i--)); do
  day=${names[i]:8:8}
  if ((i < ${#names[@]} - 2)) && [[ -v days[$day] || ${#days[@]} -ge 7 ]]; then
    rm -- "${names[i]}"
  fi
  days[$day]=1
done

echo "$dump is on record. $(df --human-readable --output=avail . | tail -n 1 | tr -d ' ') left"
