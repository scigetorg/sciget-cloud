#!/usr/bin/env bash
# Create or converge the cluster before the server accepts network connections.
# Runs in an init container on every pod start, so every step is repeatable.
set -Eeuo pipefail
# A crashing process must not write a core file to the data volume.
ulimit -c 0
umask 077
export LC_ALL=C
: "${TRE_SUPERUSER_PASSWORD:?}" "${TRE_OWNER_PASSWORD:?}" "${TRE_BROKER_PASSWORD:?}"
: "${TRE_DATA_CLASSIFICATION:?}" "${TRE_TEST_FIXTURE:?}"

names=(TRE_SUPERUSER_PASSWORD TRE_OWNER_PASSWORD TRE_BROKER_PASSWORD)
# The chart sets this only while the airlock is on.
if [ "${TRE_AIRLOCK:-}" = true ]; then
  names+=(TRE_AIRLOCK_PASSWORD)
fi
for name in "${names[@]}"; do
  if [[ ! ${!name:-} =~ ^[[:graph:]]{32,}$ ]]; then
    echo "$name must have at least 32 characters and no space or line break" >&2
    exit 1
  fi
done

data=/var/lib/postgresql/data/pgdata
sql=/opt/tre-postgres

# server.sh has the reason. The server that is started here inherits it.
exec {lock}>>"$data.lock"
locked=0
flock --timeout 130 "$lock" || locked=$?
if [ "$locked" -eq 1 ]; then
  echo "another container still has the data volume" >&2
  exit 1
elif [ "$locked" -ne 0 ]; then
  echo "the data volume cannot be locked, flock ended with status $locked. Its file system must support locks" >&2
  exit 1
fi

if [ ! -d "$data" ]; then
  # Build aside and rename, so an interrupted initdb is never taken as complete.
  rm -rf "$data.init"
  initdb --pgdata="$data.init" --username=postgres --encoding=UTF8 \
    --locale=C.UTF-8 --data-checksums --auth-local=peer --auth-host=scram-sha-256 \
    --pwfile=<(printf '%s\n' "$TRE_SUPERUSER_PASSWORD")
  mv "$data.init" "$data"
fi
# The server container mounts a directory of the volume for temporary files here.
# The runtime would create a missing one as root, and Postgres could not write to
# it without the mount.
mkdir -p "$data/base/pgsql_tmp"
# Earlier charts mounted the whole volume there, and one of them kept the queue of
# NOTIFY in pg_notify. What a crash left of that would stay, and may fill the volume,
# so it goes first. There can be more files than fit into the arguments of one command.
find /temp -mindepth 1 -maxdepth 1 -name 'pgsql_tmp[0-9]*' -exec rm -rf -- {} +
rm -rf /temp/pg_notify
# For temporary files, and for the queue of NOTIFY. After a rollback, Postgres finds
# both among its temporary files, and removes what is named like one, with its content.
mkdir -p /temp/pgsql_tmp /temp/pgsql_tmp.notify

# Socket only, and statement logging off: the role statements carry passwords.
stop() { pg_ctl --pgdata="$data" --mode=fast --wait stop; }
trap stop EXIT
pg_ctl --pgdata="$data" --wait --timeout=300 --options="\
 -c listen_addresses='' -c unix_socket_directories=/var/run/postgresql\
 -c hba_file=/etc/tre-postgres/pg_hba.conf -c logging_collector=off -c ssl=off\
 -c shared_preload_libraries=''\
 -c log_statement=none -c log_min_duration_statement=-1\
 -c log_min_error_statement=panic" start

export PGHOST=/var/run/postgresql PGUSER=postgres
psql --no-psqlrc --quiet --set=ON_ERROR_STOP=1 --dbname=postgres --file="$sql/roles.sql"
psql --no-psqlrc --quiet --set=ON_ERROR_STOP=1 --dbname=tre --file="$sql/database.sql"
# One transaction: a start that is interrupted leaves no fixture without its generation of
# the data, and an airlock that is all on or all off.
files=()
if [ "$TRE_TEST_FIXTURE" = true ]; then
  files+=(--file="$sql/fixture.sql")
fi
if [ "${TRE_AIRLOCK:-}" = true ]; then
  files+=(--file="$sql/airlock.sql")
else
  files+=(--file="$sql/airlock_off.sql")
fi
psql --no-psqlrc --quiet --set=ON_ERROR_STOP=1 --single-transaction --dbname=tre "${files[@]}"
