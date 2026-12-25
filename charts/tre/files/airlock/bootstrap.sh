#!/usr/bin/env bash
# Create the cluster, or bring roles, schema, functions and grants to the state of the
# chart, before the server accepts network connections. Runs in an init container on every
# pod start, so every step is repeatable.
set -Eeuo pipefail
umask 077
export LC_ALL=C

for name in AIRLOCK_CONTROLLER_PASSWORD AIRLOCK_WEB_PASSWORD AIRLOCK_BACKUP_PASSWORD; do
  if [[ ! ${!name:-} =~ ^[[:graph:]]{32,}$ ]]; then
    echo "$name must have at least 32 characters and no space or line break" >&2
    exit 1
  fi
done

data=/var/lib/postgresql/data/pgdata
files=/opt/airlock-postgres

if [ ! -d "$data" ]; then
  # Build aside and rename, so an interrupted initdb is never taken as complete.
  rm -rf "$data.init"
  # The superuser gets no password.
  initdb --pgdata="$data.init" --username=postgres --encoding=UTF8 \
    --locale=C.UTF-8 --data-checksums --auth-local=peer --auth-host=reject
  mv "$data.init" "$data"
fi

# Socket only, and statement logging off: the role statements carry passwords.
stop() { pg_ctl --pgdata="$data" --mode=fast --wait stop; }
trap stop EXIT
pg_ctl --pgdata="$data" --wait --timeout=300 --options="\
 -c listen_addresses='' -c unix_socket_directories=/var/run/postgresql\
 -c hba_file=$files/pg_hba.conf -c ssl=off\
 -c log_statement=none -c log_min_duration_statement=-1\
 -c log_min_error_statement=panic" start

export PGHOST=/var/run/postgresql PGUSER=postgres
psql --no-psqlrc --quiet --set=ON_ERROR_STOP=1 --dbname=postgres --file="$files/roles.sql"
psql --no-psqlrc --quiet --set=ON_ERROR_STOP=1 --dbname=airlock --single-transaction --file="$files/records.sql"
