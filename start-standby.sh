#!/bin/sh
set -eu
if [ ! -s "$PGDATA/PG_VERSION" ]; then
  chown postgres:postgres "$PGDATA"
  chmod 700 "$PGDATA"
  export PGPASSWORD="$REPLICATION_PASSWORD"
  gosu postgres pg_basebackup --no-password --pgdata="$PGDATA" --wal-method=stream --checkpoint=fast --dbname="host=db port=5432 user=nexsentra_replica application_name=nexsentra_standby" --write-recovery-conf
  unset PGPASSWORD
  test -f "$PGDATA/standby.signal"
  gosu postgres touch "$PGDATA/nexsentra-standby"
fi
test -f "$PGDATA/nexsentra-standby"
unset REPLICATION_PASSWORD
exec gosu postgres postgres -D "$PGDATA" -c synchronous_standby_names= -c synchronous_commit=on
