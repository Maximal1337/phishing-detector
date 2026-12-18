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

-- PostgreSQL lets every role (PUBLIC) create temporary tables in a new database; the API's role must not. The owner
-- keeps the right. This takes effect only when the migrate job connects as the database's owner (or a superuser), as
-- it does in compose; any other role gets a warning and nothing changes.
DO $$
BEGIN
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END
$$;
