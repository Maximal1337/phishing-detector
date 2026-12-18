package phishdet.migrate.migrations;

import java.sql.Connection;
import java.sql.SQLException;

import org.flywaydb.core.api.migration.BaseJavaMigration;
import org.flywaydb.core.api.migration.Context;

/**
 * The index steps of webapp/storage.py migrate() (:173-185), outside a transaction because CREATE INDEX CONCURRENTLY
 * can't run inside one:
 * <ol>
 * <li>an invalid {@code scans_trusted_flag_shas} (left by an interrupted concurrent build) is dropped;</li>
 * <li>the partial index is created if missing: (sender_domain, email_sha256) of trusted phishing rows only, so the
 * history check is an index-only scan of at most five entries however big the table grows;</li>
 * <li>the indexes of earlier versions are dropped;</li>
 * <li>ANALYZE, so the planner has statistics for the generated column at once.</li>
 * </ol>
 * If a run is interrupted, Flyway records a failed entry for V2. Delete it from flyway_schema_history and run the
 * migrate job again (the README's migration runbook gives both commands); the rerun drops the invalid index and builds
 * it again.
 */
public class V2__TrustedFlagIndex extends BaseJavaMigration {

    static final String INDEX = "scans_trusted_flag_shas";

    @Override
    public boolean canExecuteInTransaction() {
        return false;
    }

    @Override
    public void migrate(Context context) throws SQLException {
        Connection connection = context.getConnection();
        Boolean valid = null;
        try (var check = connection.prepareStatement("SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(?)")) {
            check.setString(1, INDEX);
            try (var rows = check.executeQuery()) {
                if (rows.next()) {
                    valid = rows.getBoolean(1);
                }
            }
        }
        try (var statement = connection.createStatement()) {
            if (Boolean.FALSE.equals(valid)) {
                statement.execute("DROP INDEX CONCURRENTLY " + INDEX);
            }
            statement.execute("CREATE INDEX CONCURRENTLY IF NOT EXISTS " + INDEX
                    + " ON scans (sender_domain, email_sha256) WHERE verdict = 'phishing' AND trusted");
            statement.execute("DROP INDEX CONCURRENTLY IF EXISTS scans_domain_verdict");
            statement.execute("DROP INDEX CONCURRENTLY IF EXISTS scans_trusted_flags");
            statement.execute("ANALYZE scans");
        }
    }
}
