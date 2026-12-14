#!/bin/sh
# Invoked only during initialization of a fresh PostgreSQL volume.
(
  set -eu
  printf '%s' "$REPLICATION_PASSWORD" | grep -Eq '^[0-9a-f]{64}$'
  test "${#REPLICATION_PASSWORD}" -eq 64
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<SQL
    CREATE ROLE nexsentra_replica WITH REPLICATION LOGIN PASSWORD '$REPLICATION_PASSWORD';
SQL
  printf '\nhost replication nexsentra_replica samenet scram-sha-256\n' >> "$PGDATA/pg_hba.conf"
  cat >> "$PGDATA/postgresql.conf" <<'CONF'
wal_level = replica
wal_keep_size = '256MB'
synchronous_standby_names = 'nexsentra_standby'
synchronous_commit = remote_apply
CONF
  touch "$PGDATA/nexsentra-primary"
)
