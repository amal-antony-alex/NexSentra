# PostgreSQL continuity

The default installation has a single PostgreSQL instance. The optional deploy/compose/compose.postgres.yml overlay adds one physical standby and routes new API and worker connections to a writable host. It is intended for a fresh, isolated installation on a trusted Docker network. There is no automated leader election. A fault affecting the Docker host or its storage can affect both copies. Maintain independent encrypted backups.

## Drill

Run `python3 scripts/quality/db-drill.py` after `sh deploy/build.sh` under Ubuntu with port 18083 free. The script uses a unique Compose project with independent random credentials. No live connectors are enabled. The script destroys only that drill's disposable containers and volumes on exit. CI runs this alongside the application replica drill.

The test checks synchronous replication, stops the worker and records an approval. It verifies the standby journal before terminating the primary, verifies the primary is stopped, promotes the standby, compares evidence, timeline and case snapshots, and retries the original event. The restarted worker must process one queued action. This does not simulate a network partition or interrupted vendor API call.

## Dedicated installation

1. Use a new Compose project name and independent credentials. Never point this overlay at an existing installation to perform an upgrade. The primary and standby data volumes are separate from the default volume. Supply REPLICATION_PASSWORD as a separate random 64-character lowercase hex string in the private environment. Protect the standby volume, which includes connection information.
2. Start with `docker compose -p nexsentra-pair -f docker-compose.yml -f deploy/compose/compose.postgres.yml up -d --no-build --wait`. The initialization script creates a limited replication principal. The standby obtains a physical base backup. Migrations target the initial primary. The API and worker select a read-write connection.
3. Verify the primary has a streaming nexsentra_standby entry with sync_state equal to sync in pg_stat_replication. Confirm pg_is_in_recovery() returns true on the standby. Monitor replication delay, free disk, WAL availability and connection health. With remote_apply enabled a missing standby can stall commits. A read-only health probe alone does not verify that writes are succeeding.
4. For independent fault domains use managed PostgreSQL or a separately operated cluster with TLS, independent storage, quorum and fencing. The overlay has no cross-host encryption or automatic fencing.

## Incident procedure

Stop traffic and pause new integrations. Have the database operator fence the old primary before promotion. Verify no restart agent or network route can restore it as a writer. If fencing is uncertain, stay on the manual runbook. Check recovery state and WAL replay position and record any uncertainty about the last committed transaction. After authorization run `SELECT pg_promote(true,30);` on the selected standby. Confirm pg_is_in_recovery() returns false. Check the authenticated case timeline and validate a controlled write before resuming traffic.

The promoted instance is a single writer until redundancy is rebuilt. Never restart the old primary alongside the promoted instance. A normal Compose up or the default deployment script could restart the original primary. Block those operations until the topology is reconciled. Snapshot the promoted database, reconcile external action receipts, build a new standby from the authoritative timeline and verify synchronization before the next failover drill. Expire restored login sessions before reopening access.

References include the [PostgreSQL standby guide](https://www.postgresql.org/docs/16/warm-standby.html), [base backup options](https://www.postgresql.org/docs/16/app-pgbasebackup.html) and [multiple-host connections](https://www.postgresql.org/docs/16/libpq-connect.html).
