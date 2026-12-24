#!/bin/sh
# Creates the least-privilege runtime role. Migrations run as the owner and grant it access.
set -eu
psql -v ON_ERROR_STOP=1 -v pw="$POSTGRES_APP_PASSWORD" --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
CREATE ROLE agentguard_app LOGIN PASSWORD :'pw' NOSUPERUSER NOCREATEDB NOCREATEROLE;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL
