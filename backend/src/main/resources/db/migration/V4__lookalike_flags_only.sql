-- A new rule for `trusted`, the same as in webapp/storage.py: the domain is a lookalike, the score alone makes the scan
-- phishing, and the history didn't flag it. A DMARC pass no longer counts: an uploaded file doesn't prove who sent it.
--
-- This rewrites the table and its index under an exclusive lock (seconds for 10^5-10^6 rows). Give up after 5 s rather
-- than queue the app's queries behind a long wait; the migrate job can be run again.
SET LOCAL lock_timeout = '5s';

ALTER TABLE scans ALTER COLUMN trusted SET EXPRESSION AS (
  signals @> '[{"id":"sender.lookalike_domain"}]' AND score >= 50 AND NOT signals @> '[{"id":"history.domain_flagged"}]'
);

ANALYZE scans;  -- the new expression drops the column's statistics
