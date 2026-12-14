#!/bin/sh
set -eu
tar --mtime=2025-01-01 --owner=0 --group=0 --exclude=__pycache__ --exclude=.env -cf - backend/Dockerfile backend/app backend/alembic backend/alembic.ini backend/requirements.txt backend/constraints.txt frontend/src frontend/public frontend/index.html frontend/vite.config.js frontend/package*.json | docker build -f backend/Dockerfile -t "${NEXSENTRA_IMAGE:-nexsentra:local}" -
