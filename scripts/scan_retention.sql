-- Run with psql -X as the table owner, in its own session (COMMIT per batch).
\set ON_ERROR_STOP on
\getenv days SCAN_RETENTION_DAYS
\if :{?days}
\else
    \echo Scan retention disabled: SCAN_RETENTION_DAYS is unset.
    \quit
\endif
\if :{?mode}
\else
    \set mode dry-run
\endif

SET row_security = off;
SET lock_timeout = '5s';
SET timezone = 'UTC';
SET phishdet.retention_days = :'days';
SET phishdet.retention_mode = :'mode';

DO $cleanup$
DECLARE
    days integer := current_setting('phishdet.retention_days')::integer;
    mode text := current_setting('phishdet.retention_mode');
    cutoff timestamptz;
    first_id bigint;
    last_id bigint;
    batch_end bigint;
    affected bigint;
    flags bigint;
    total bigint := 0;
BEGIN
    IF days < 1 OR mode NOT IN ('dry-run', 'apply') THEN
        RAISE EXCEPTION 'Expected positive SCAN_RETENTION_DAYS and mode dry-run or apply';
    END IF;
    cutoff := now() - make_interval(days => days);
    RAISE NOTICE 'Scan retention: mode=%, before=% UTC, all organisations', mode, cutoff;
    IF mode = 'dry-run' THEN
        SELECT count(*), count(*) FILTER (WHERE trusted AND verdict = 'phishing' AND org IS NOT NULL)
          INTO affected, flags FROM public.scans WHERE scanned_at < cutoff;
        RAISE NOTICE 'Eligible scans: %, including trusted phishing flags: %', affected, flags;
        RETURN;
    END IF;

    -- Bound this pass even if scans keep arriving. Walk the primary key once, including gaps
    -- and rows inserted out of timestamp order. Recheck the age when deleting.
    SELECT min(id), max(id) INTO first_id, last_id FROM public.scans;
    WHILE first_id <= last_id LOOP
        WITH expired AS (
            SELECT id FROM public.scans
            WHERE id BETWEEN first_id AND last_id AND scanned_at < cutoff
            ORDER BY id LIMIT 1000
        ), removed AS (
            DELETE FROM public.scans
            WHERE id IN (SELECT id FROM expired) AND scanned_at < cutoff
            RETURNING id
        )
        SELECT max(id), (SELECT count(*) FROM removed) INTO batch_end, affected FROM expired;
        EXIT WHEN batch_end IS NULL;
        COMMIT;
        total := total + affected;
        RAISE NOTICE 'Committed batch: % deleted, total: %', affected, total;
        EXIT WHEN batch_end = last_id;
        first_id := batch_end + 1;
    END LOOP;
    RAISE NOTICE 'Deleted scans: %', total;
END
$cleanup$;
