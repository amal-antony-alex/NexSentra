#!/bin/sh
set -eu
python3 scripts/ops/bootstrap.py --lab
export COMPOSE_ENV_FILES=.lab.env
unset WAZUH_SIGNING_SECRET RUNTIME_PASSWORD POSTGRES_PASSWORD NEXSENTRA_API_KEYS REPLICATION_PASSWORD
export TICKET_TOKEN= RESPONSE_TOKEN= CONTEXT_TOKEN= JIRA_TOKEN= NEXSENTRA_IMAGE=nexsentra:local
export NEXSENTRA_PORT=18081
export COMPOSE_PROJECT_NAME=nexsentra-lab
export RESPONSE_URL= TICKET_URL= CONTEXT_URL= NEXSENTRA_NOTIFICATION_WEBHOOK_URL= VIRUSTOTAL_API_KEY= ALLOW_AUTOMATIC_RESPONSE=false
export OIDC_ISSUER= OIDC_CLIENT_ID= OIDC_CLIENT_SECRET= OIDC_ROLE_MAP= OIDC_REQUIRED=false
export JIRA_SITE= JIRA_TOKEN= SLACK_INTERACTIVE=false SLACK_SIGNING_SECRET=
sh deploy/build.sh
sh scripts/quality/check-delivery.sh
python3 scripts/quality/inventory.py
docker compose up -d --no-build --wait --wait-timeout 120
python3 scripts/quality/smoke.py
docker compose restart worker
docker compose up -d --no-build --wait --wait-timeout 90
python3 scripts/quality/smoke.py

docker compose exec -T api python - < scripts/quality/access-check.py
docker compose exec -T api python - < scripts/quality/security-check.py
docker compose exec -T api python - < scripts/quality/syslog-check.py
docker compose exec -T api python - < scripts/quality/analytics-check.py
docker compose exec -T api python - < scripts/quality/contracts.py
docker compose exec -T api python - < scripts/quality/identity-check.py
docker compose exec -T api python - < scripts/quality/channel-check.py
docker compose exec -T api python - < scripts/quality/behavior-check.py
docker compose exec -T api python - < scripts/quality/m365-check.py
docker compose exec -T api python - < scripts/quality/graph-check.py
docker compose exec -T api python - < scripts/quality/defender-check.py
docker compose exec -T api python - < scripts/quality/entra-check.py
docker compose exec -T api python - < scripts/quality/stix-check.py
python3 scripts/quality/archive-check.py
