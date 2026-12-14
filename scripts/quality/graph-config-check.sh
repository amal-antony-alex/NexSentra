#!/bin/sh
# Stop before authentication. Validate the volume as the unprivileged collector account.
set -eu
python3 scripts/ops/bootstrap.py --lab
export COMPOSE_ENV_FILES=.lab.env
unset RUNTIME_PASSWORD POSTGRES_PASSWORD NEXSENTRA_API_KEYS REPLICATION_PASSWORD
export TICKET_TOKEN= RESPONSE_TOKEN= CONTEXT_TOKEN= JIRA_TOKEN= NEXSENTRA_IMAGE=nexsentra:local
export CEF_CERT_DIR=/tmp CEF_CLIENT_NAMES=test.example CEF_COLLECTOR_KEY=test
docker compose -f docker-compose.yml -f deploy/compose/compose.syslog.yml config --quiet
export TEAMS_CISO_WEBHOOK=https://test.api.powerplatform.com/ciso
export TEAMS_IT_WEBHOOK=https://test.api.powerplatform.com/it
export TEAMS_LEGAL_WEBHOOK=https://test.api.powerplatform.com/legal
export CONSOLE_URL=https://console.example.org
docker compose -f docker-compose.yml -f deploy/compose/compose.teams.yml config --quiet
export GRAPH_TENANT_ID=00000000-0000-0000-0000-000000000000
export M365_TENANT_ID="$GRAPH_TENANT_ID" M365_CLIENT_ID=test M365_CLIENT_SECRET=test M365_INGEST_KEY=test
docker compose -p nexsentra-lab -f docker-compose.yml -f deploy/compose/compose.m365.yml run --rm --no-deps -T m365 python -c '
import os
from app.m365 import STATE,store,streams
assert os.getuid()==10001
assert "NEXSENTRA_DATABASE_URL" not in os.environ and "NEXSENTRA_API_KEYS" not in os.environ
assert streams()==["Audit.Exchange","Audit.SharePoint"]
store(STATE/"write-test.json",{"until":1})
print("M365 collector checkpoint volume verified without tenant access")
'
export GRAPH_CLIENT_ID=test GRAPH_CLIENT_SECRET=test GRAPH_INGEST_KEY=test
export NEXSENTRA_IMAGE=nexsentra:local
export MDE_ENABLED=false MDE_COLLECTOR_ACTOR=test MDE_TENANT_ID="$GRAPH_TENANT_ID"
export MDE_DEVICE_IDS=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb MDE_CLIENT_ID=test MDE_CLIENT_SECRET=test
docker compose -f docker-compose.yml -f deploy/compose/compose.graph.yml -f deploy/compose/compose.defender.yml config --quiet
export ENTRA_ENABLED=true ENTRA_TENANT_ID="$GRAPH_TENANT_ID"
export ENTRA_USER_IDS=11111111-1111-4111-8111-111111111111
export ENTRA_COLLECTOR_ACTOR=local-automation ENTRA_CLIENT_ID=test ENTRA_CLIENT_SECRET=test
docker compose -f docker-compose.yml -f deploy/compose/compose.graph.yml -f deploy/compose/compose.entra.yml config --quiet
docker compose -p nexsentra-lab -f docker-compose.yml -f deploy/compose/compose.graph.yml run --rm --no-deps -T graph python -c '
import os
from pathlib import Path
from app.graph import STATE,store
assert os.getuid()==10001
assert "NEXSENTRA_DATABASE_URL" not in os.environ
assert "NEXSENTRA_API_KEYS" not in os.environ
store(STATE/"test.json",{"until":1})
assert (STATE/"test.json").is_file()
print("Collector runs unprivileged and can write its own checkpoints")
'
