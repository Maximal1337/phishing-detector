#!/usr/bin/env bash
# Runs once, when the PostgreSQL image initialises a new, empty data directory (docker-entrypoint-initdb.d).
# Creates the API's login role. Its password comes from APP_DB_PASSWORD through a psql variable, so it is never
# written to a file or shown in a log. The migration V3__app_role.sql grants the group role its rights (SELECT and
# INSERT on scans); the group is created here too, because this script runs before the migrations do.
set -euo pipefail
: "${APP_DB_PASSWORD:?APP_DB_PASSWORD must be set for the db service}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -v app_password="$APP_DB_PASSWORD" <<'SQL'
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'phishdet_app_rw') THEN
    CREATE ROLE phishdet_app_rw NOLOGIN;
  END IF;
END
$$;
SELECT format('CREATE ROLE phishdet_app LOGIN IN ROLE phishdet_app_rw PASSWORD %L', :'app_password')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'phishdet_app')
\gexec
SQL
