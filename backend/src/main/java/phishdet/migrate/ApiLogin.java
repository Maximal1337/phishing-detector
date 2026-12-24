package phishdet.migrate;

import java.sql.Connection;
import java.sql.SQLException;

import org.postgresql.PGConnection;

/**
 * The API's database login {@code phishdet_app}: made when it is missing, and given the password of APP_DB_PASSWORD on
 * every run, so a changed one takes effect. Its rights come from the group phishdet_app_rw (V3): read and add scan rows.
 */
final class ApiLogin {

    private ApiLogin() {
    }

    /** All or nothing; the owner needs the right to create roles, not to be a superuser. */
    static void set(Connection owner, String password) throws SQLException {
        owner.setAutoCommit(false);
        try (var statement = owner.createStatement()) {
            statement.execute("SELECT pg_advisory_xact_lock(hashtext('phishdet_app'))"); // two jobs at once take turns
            statement.execute("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'phishdet_app') THEN"
                    + " CREATE ROLE phishdet_app LOGIN; END IF; END $$");
            statement.execute("GRANT phishdet_app_rw TO phishdet_app");
        }
        // The driver hashes the password itself, so neither the statement nor the database's log ever holds it.
        owner.unwrap(PGConnection.class).alterUserPassword("phishdet_app", password.toCharArray(), "scram-sha-256");
        owner.commit();
    }
}
