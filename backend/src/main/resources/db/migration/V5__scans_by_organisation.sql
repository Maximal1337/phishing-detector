-- Every scan belongs to an organisation and names its author. Rows from before keep NULL in both: no organisation sees
-- them and they flag nothing (the README has the owner's command that gives them to a person).
SET LOCAL lock_timeout = '5s';

-- The organisation's name: the part after '@' in anna@acme, and the part before ':' in the group acme:analyst.
CREATE DOMAIN org_name AS text CHECK (VALUE ~ '^[a-z0-9][a-z0-9-]{0,31}$');

ALTER TABLE scans
  ADD COLUMN org   org_name,
  ADD COLUMN login text CHECK (login ~ '^[a-z0-9][a-z0-9._-]{0,31}$'),
  ADD CONSTRAINT scans_author CHECK ((org IS NULL) = (login IS NULL));

CREATE INDEX scans_org_flags    ON scans (org, sender_domain, email_sha256) WHERE verdict = 'phishing' AND trusted;
CREATE INDEX scans_org_latest   ON scans (org, id);
CREATE INDEX scans_login_latest ON scans (org, login, id);
DROP INDEX scans_trusted_flag_shas;

-- The API's login sees and adds only the rows of the organisation its transaction names in app.org. A statement
-- without that setting is an error, never an empty answer: current_setting() fails when it was never set, and the
-- domain refuses the '' that an earlier transaction of the connection leaves behind. USING also checks inserted rows.
-- ENABLE, not FORCE: the owner (this job, a backup) still sees every row.
ALTER TABLE scans ENABLE ROW LEVEL SECURITY;
CREATE POLICY scans_of_one_organisation ON scans TO phishdet_app_rw
  USING (org = current_setting('app.org')::org_name);

ANALYZE scans;
