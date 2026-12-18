#!/bin/sh
# Runs once on first container start (docker-entrypoint-initdb.d).
set -eu

: "${HR_OWNER_PASSWORD:?HR_OWNER_PASSWORD must be set}"
: "${HR_APP_PASSWORD:?HR_APP_PASSWORD must be set}"

psql -v ON_ERROR_STOP=1 \
    --username "$POSTGRES_USER" \
    --dbname "$POSTGRES_DB" \
    -v owner_password="$HR_OWNER_PASSWORD" \
    -v app_password="$HR_APP_PASSWORD" \
    -v dbname="$POSTGRES_DB" \
    -f /bootstrap/roles.sql
