#!/usr/bin/env bash
# Runs once when db-rds (compose.test.yml) starts, and makes it like PostgreSQL on RDS: TLS with a certificate that an
# authority of its own has signed for the name db-rds, and an owner who may create roles but is no superuser. The keys live
# as long as the container. Every statement goes to a log file that the tests read through SQL.
set -euo pipefail
cd "$PGDATA"

ec=(-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes)
for authority in ours foreign; do
    openssl req -x509 "${ec[@]}" -days 2 -subj "/CN=$authority" -keyout "$authority.key" -out "$authority.pem" 2>/dev/null
done
openssl req "${ec[@]}" -subj "/CN=db-rds" -keyout server.key -out server.csr 2>/dev/null
openssl x509 -req -in server.csr -CA ours.pem -CAkey ours.key -days 2 -extfile <(echo "subjectAltName=DNS:db-rds") \
    -out server.crt 2>/dev/null

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
ALTER SYSTEM SET ssl = on;
ALTER SYSTEM SET logging_collector = on;
ALTER SYSTEM SET log_statement = 'all';
ALTER SYSTEM SET password_encryption = 'md5'; -- the job must not leave the choice to the server
CREATE ROLE rds_owner LOGIN CREATEROLE PASSWORD 'ci-only-owner';
SQL
