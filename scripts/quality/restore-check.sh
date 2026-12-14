#!/bin/sh
# Use only disposable staging records. Run PostgreSQL in an isolated tmpfs.
set -eu
python3 scripts/ops/bootstrap.py --lab
export COMPOSE_ENV_FILES=.lab.env
unset RUNTIME_PASSWORD POSTGRES_PASSWORD NEXSENTRA_API_KEYS REPLICATION_PASSWORD
export TICKET_TOKEN= RESPONSE_TOKEN= CONTEXT_TOKEN= JIRA_TOKEN= NEXSENTRA_IMAGE=nexsentra:local
expected=$(docker compose -p nexsentra-lab exec -T db psql -U nexsentra -Atc "SELECT count(*) FROM evidence" </dev/null)
test "$expected" -gt 0
if [ "${1:-}" = "--stdin" ]; then
  cat
else
  docker compose -p nexsentra-lab exec -T db pg_dump -U nexsentra --no-acl --no-owner -Fc nexsentra
fi |
  docker run --rm -i --network none --user postgres --tmpfs /tmp:rw,mode=1777 -e EXPECTED="$expected" postgres:16@sha256:f1c3376c26f2609ab9f29f71f824103fe2fcd8ee0346485cb6122a4f93df6f94 sh -ec '
    initdb -D /tmp/data -A trust >/dev/null
    pg_ctl -D /tmp/data -l /tmp/server.log -o "-k /tmp -c listen_addresses=" -w start
    pg_restore -h /tmp --no-acl --no-owner --exit-on-error -d postgres
    test "$(psql -h /tmp -Atc "SELECT count(*) FROM evidence" </dev/null)" = "$EXPECTED"
    test "$(psql -h /tmp -Atc "SELECT count(*) FROM journal")" -gt 0
    test "$(psql -h /tmp -Atc "SELECT count(*) FROM approval_decisions")" -gt 0
    test "$(psql -h /tmp -Atc "SELECT count(*) FROM reference_editions")" -gt 0
    if psql -h /tmp -v ON_ERROR_STOP=1 -c "UPDATE journal SET detail=detail WHERE false" >/dev/null 2>&1; then
      echo "Missing immutability trigger" >&2
      exit 1
    fi
    pg_ctl -D /tmp/data -m fast -w stop
    echo "Staging restore and evidence count verified"
  '
