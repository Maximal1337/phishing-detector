-- The API's rights: read and add scan rows, nothing else (no UPDATE, no DELETE, no DDL). They go to a group role; the
-- login role phishdet_app is a member of it, created outside the migrations so its password is never in a file
-- (db/init/10-app-login.sh in compose; the AWS track creates it there).
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'phishdet_app_rw') THEN
    CREATE ROLE phishdet_app_rw NOLOGIN;
  END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO phishdet_app_rw;
GRANT SELECT, INSERT ON scans TO phishdet_app_rw;
GRANT USAGE ON SEQUENCE scans_id_seq TO phishdet_app_rw;
