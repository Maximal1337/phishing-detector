-- The scans table exactly as webapp/storage.py creates it (:18-28), and its generated column `trusted`, the
-- poisoning rule computed by PostgreSQL from `signals` (:30-38): true when the scan passed DMARC for its domain or the
-- domain was a lookalike. Idempotent, so it is also a no-op on a database made by today's Python migrate().
CREATE TABLE IF NOT EXISTS scans (
  id            bigserial   PRIMARY KEY,
  scanned_at    timestamptz NOT NULL DEFAULT now(),
  email_sha256  char(64)    NOT NULL,
  sender_domain text,
  verdict       text        NOT NULL,
  score         smallint    NOT NULL,
  signals       jsonb       NOT NULL
);

-- Adding the column rewrites the table under an exclusive lock (seconds for 10^5-10^6 rows). Give up after 5 s rather
-- than queue the app's queries behind a long wait; the migrate job can be run again.
SET LOCAL lock_timeout = '5s';

ALTER TABLE scans ADD COLUMN IF NOT EXISTS trusted boolean GENERATED ALWAYS AS (
  signals @> '[{"id":"auth.dmarc_pass"}]' OR signals @> '[{"id":"sender.lookalike_domain"}]'
) STORED;
