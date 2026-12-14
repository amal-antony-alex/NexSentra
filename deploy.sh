#!/bin/sh
# Run on a pre-provisioned Docker host with an existing Compose installation.
set -eu
umask 077
: "${NEXSENTRA_IMAGE:?Set the tested image by digest}"
: "${INSTALL_DIR:?Supply the existing installation path}"
: "${BACKUP_DIR:?Supply a protected backup directory}"
printf '%s\n' "$NEXSENTRA_IMAGE" | grep -Eq '^ghcr\.io/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$'
test -d "$BACKUP_DIR"
test -f "$INSTALL_DIR/.env"
test -f "$INSTALL_DIR/docker-compose.yml"
test -f docker-compose.yml
release=$(mktemp -d "$BACKUP_DIR/nexsentra.XXXXXXXX")
cp "$INSTALL_DIR/docker-compose.yml" "$release/previous.yml"
cp docker-compose.yml "$release/candidate.yml"
cd "$INSTALL_DIR"
docker compose config --quiet
docker compose exec -T db pg_isready -U nexsentra
docker inspect --format '{{.Image}}' "$(docker compose ps -q api)" > "$release/previous-image"
docker pull "$NEXSENTRA_IMAGE"
docker compose --project-directory . -f "$release/candidate.yml" config --quiet
echo "Maintenance window starting. Rollback material is in $release"
docker compose stop -t 60 api worker
docker compose exec -T db pg_dump -U nexsentra -Fc nexsentra > "$release/nexsentra.dump"
docker compose exec -T db pg_restore -l < "$release/nexsentra.dump" > "$release/contents"
cp "$release/candidate.yml" docker-compose.yml
docker compose up -d --no-build --wait --wait-timeout 180
docker compose exec -T api python -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:8000/ready",timeout=5)'
printf 'NEXSENTRA_IMAGE=%s\n' "$NEXSENTRA_IMAGE" > release.env
echo "Release verified. Include --env-file .env --env-file release.env for subsequent Compose operations."
