#!/usr/bin/env bash
# Called by contract.sh with the test Compose command. Use a separate database on db-it.
set -euo pipefail
compose=("$@")
db="retention_$$"
psql_it() { "${compose[@]}" exec -T db-it psql -X -qAt -v ON_ERROR_STOP=1 -U phishdet -d "$db" "$@"; }
run_cleanup() {
    "${compose[@]}" exec -T -e "SCAN_RETENTION_DAYS=$1" db-it psql -X -q -U phishdet -d "$db" "${@:2}" \
        < scripts/scan_retention.sql
}

"${compose[@]}" exec -T db-it createdb -U phishdet "$db"
trap '"${compose[@]}" exec -T db-it dropdb -U phishdet "$db"' EXIT
(
    echo 'BEGIN;'
    cat backend/src/main/resources/db/migration/V1__scans.sql
    # V2 creates this index in Java; V5 replaces it.
    echo 'CREATE INDEX scans_trusted_flag_shas ON scans (sender_domain);'
    cat backend/src/main/resources/db/migration/V{3,4,5}__*.sql
    echo 'COMMIT;'
) | psql_it
psql_it <<'SQL'
INSERT INTO scans (org, login, scanned_at, email_sha256, verdict, score, signals)
SELECT CASE WHEN i % 2 = 0 THEN 'one' ELSE 'two' END, 'alice',
       now() - CASE WHEN i IN (2, 1500) THEN interval '29 days' ELSE interval '31 days' END,
       repeat('a', 64), 'phishing', 75, '[{"id":"sender.lookalike_domain"}]'
FROM generate_series(1, 2003) i;
SQL

psql_it < scripts/scan_retention.sql
run_cleanup 30 2>&1 | grep -F 'Eligible scans: 2001, including trusted phishing flags: 2001'
for invalid in 0 -1 bad ''; do
    if run_cleanup "$invalid" -v mode=apply 2>/dev/null; then exit 1; fi
done
if run_cleanup 30 -v mode=typo 2>/dev/null; then exit 1; fi
[[ $(psql_it -c 'SELECT count(*) FROM scans') == 2003 ]]
output=$(run_cleanup 30 -v mode=apply 2>&1)
echo "$output"
[[ $(grep -c 'Committed batch:' <<< "$output") == 3 ]]
[[ $(psql_it -c 'SELECT array_agg(id ORDER BY id) FROM scans') == '{2,1500}' ]]
run_cleanup 30 -v mode=apply 2>&1 | grep -F 'Deleted scans: 0'

# Force the second batch to fail. Only the first batch should survive the rollback.
psql_it <<'SQL'
INSERT INTO scans (scanned_at, email_sha256, verdict, score, signals)
SELECT now() - interval '60 days', repeat('b', 64), 'likely_legitimate', 0, '[]'
FROM generate_series(1, 1001);
CREATE TABLE blocker (scan_id bigint REFERENCES scans);
INSERT INTO blocker SELECT max(id) FROM scans;
SQL
if run_cleanup 30 -v mode=apply 2>/dev/null; then exit 1; fi
[[ $(psql_it -c 'SELECT count(*) FROM scans WHERE org IS NULL') == 1 ]]
psql_it -c 'DROP TABLE blocker'
run_cleanup 30 -v mode=apply 2>&1 | grep -F 'Deleted scans: 1'
