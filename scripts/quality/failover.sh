#!/bin/sh
# Isolated synthetic-data drill. Never change the running installation.
set -eu
python3 scripts/ops/bootstrap.py --lab
export COMPOSE_ENV_FILES=.lab.env
unset WAZUH_SIGNING_SECRET RUNTIME_PASSWORD POSTGRES_PASSWORD NEXSENTRA_API_KEYS REPLICATION_PASSWORD
export TICKET_TOKEN= RESPONSE_TOKEN= CONTEXT_TOKEN= JIRA_TOKEN= NEXSENTRA_IMAGE=nexsentra:local
export COMPOSE_FILE=docker-compose.yml:deploy/compose/compose.replicas.yml
export COMPOSE_PROJECT_NAME=nexsentra-lab-drill
export NEXSENTRA_PORT=18082
export NEXSENTRA_IMAGE=nexsentra:local
export RESPONSE_URL= TICKET_URL= CONTEXT_URL= NEXSENTRA_NOTIFICATION_WEBHOOK_URL= VIRUSTOTAL_API_KEY= ALLOW_AUTOMATIC_RESPONSE=false
export OIDC_ISSUER= OIDC_CLIENT_ID= OIDC_CLIENT_SECRET= OIDC_ROLE_MAP= OIDC_REQUIRED=false
export JIRA_SITE= JIRA_TOKEN= SLACK_INTERACTIVE=false SLACK_SIGNING_SECRET=
docker compose up -d --no-build --wait --wait-timeout 180
test "$(docker compose ps --status running -q api | wc -l)" -eq 2
test "$(docker compose ps --status running -q worker | wc -l)" -eq 2
python3 scripts/quality/concurrency.py
docker stop -t 30 nexsentra-lab-drill-api-1 nexsentra-lab-drill-worker-1
test "$(docker compose ps --status running -q api | wc -l)" -eq 1
test "$(docker compose ps --status running -q worker | wc -l)" -eq 1
sleep 5
python3 scripts/quality/smoke.py
docker compose up -d --no-build --wait --wait-timeout 120
python3 scripts/quality/concurrency.py
docker compose stop
