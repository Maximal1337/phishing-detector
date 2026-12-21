package phishdet.history;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.flywaydb.core.api.output.MigrateResult;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import com.zaxxer.hikari.HikariDataSource;

import phishdet.config.AppConfig;
import phishdet.config.Env;
import phishdet.history.ScanStore.ScanRow;
import phishdet.history.ScanStore.Signal;
import phishdet.migrate.MigrationRunner;
import phishdet.testing.TestDatabase;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The schema and the history store against compose's PostgreSQL. Each test has its own database.
 */
@Tag("integration")
class PostgresIT {

    private static final String DMARC = "[{\"id\": \"auth.dmarc_pass\", \"weight\": 0}]";
    private static final String LOOKALIKE = "[{\"id\": \"sender.lookalike_domain\", \"weight\": 35}]";

    /** The submitted Python app's schema steps (its migrate(), at the tag submission), word for word. */
    static final String[] PYTHON_MIGRATE = {
        """
        CREATE TABLE IF NOT EXISTS scans (
          id            bigserial   PRIMARY KEY,
          scanned_at    timestamptz NOT NULL DEFAULT now(),
          email_sha256  char(64)    NOT NULL,
          sender_domain text,
          verdict       text        NOT NULL,
          score         smallint    NOT NULL,
          signals       jsonb       NOT NULL
        )""",
        "ALTER TABLE scans ADD COLUMN trusted boolean GENERATED ALWAYS AS (signals @> '[{\"id\":\"sender.lookalike_domain\"}]'"
                + " AND score >= 50 AND NOT signals @> '[{\"id\":\"history.domain_flagged\"}]') STORED",
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS scans_trusted_flag_shas ON scans (sender_domain, email_sha256)"
                + " WHERE verdict = 'phishing' AND trusted",
        "ANALYZE scans",
    };
    /** The same schema with the first rule of the trusted column, where a DMARC pass counted too. */
    static final String[] FIRST_RULE = {
        PYTHON_MIGRATE[0],
        "ALTER TABLE scans ADD COLUMN trusted boolean GENERATED ALWAYS AS (signals @> '[{\"id\":\"auth.dmarc_pass\"}]' OR"
                + " signals @> '[{\"id\":\"sender.lookalike_domain\"}]') STORED",
        PYTHON_MIGRATE[2],
        PYTHON_MIGRATE[3],
    };
    /** The schema of the app version before that: no trusted column, an older index. */
    static final String[] OLD_SCHEMA = {
        PYTHON_MIGRATE[0],
        "CREATE INDEX IF NOT EXISTS scans_domain_verdict ON scans (sender_domain, verdict)",
    };
    static final String FILL = """
            INSERT INTO scans (email_sha256, sender_domain, verdict, score, signals)
            SELECT md5(g::text) || md5((g + 1)::text),
                   CASE WHEN g % 5 = 0 THEN 'spoofed.test' ELSE 'quiet' || (g % 20) || '.test' END,
                   CASE WHEN g % 5 = 0 THEN 'phishing' ELSE 'likely_legitimate' END,
                   CASE WHEN g % 5 = 0 THEN 70 ELSE 0 END,
                   CASE WHEN g % 5 = 0 THEN '[{"id": "links.ip_host", "weight": 30}]'::jsonb
                        ELSE '[{"id": "auth.dmarc_pass", "weight": 0}]'::jsonb END
            FROM generate_series(1, ROWS) g""";
    static final String FILL_CAMPAIGN = """
            INSERT INTO scans (email_sha256, sender_domain, verdict, score, signals)
            SELECT md5((-g)::text) || md5(g::text), 'hot.test', 'phishing', 70,
                   '[{"id": "sender.lookalike_domain", "weight": 35}]'::jsonb
            FROM generate_series(1, ROWS) g""";

    private static String fill(int rows) {
        return FILL.replace("ROWS", String.valueOf(rows));
    }

    private static String campaign(int rows) {
        return FILL_CAMPAIGN.replace("ROWS", String.valueOf(rows));
    }

    private static MigrateResult migrate(TestDatabase db) {
        return MigrationRunner.flyway(db.env(), "phishdet-it").migrate();
    }

    private static List<String> applied(MigrateResult result) {
        return result.migrations.stream().map(m -> m.version).toList();
    }

    private static String sha(char c) {
        return String.valueOf(c).repeat(64);
    }

    @Test
    void anEmptyDatabaseGetsTheSchemaOfPythonsMigrate() throws SQLException {
        try (var flyway = new TestDatabase(); var python = new TestDatabase()) {
            assertThat(applied(migrate(flyway))).containsExactly("1", "2", "3", "4");
            python.execute(PYTHON_MIGRATE);
            assertThat(flyway.schema()).isEqualTo(python.schema()); // same columns, generated expression and index
            assertThat(flyway.column("SELECT column_name || ' ' || is_generated FROM information_schema.columns"
                    + " WHERE table_name = 'scans' ORDER BY ordinal_position")).containsExactly("id NEVER", "scanned_at NEVER",
                    "email_sha256 NEVER", "sender_domain NEVER", "verdict NEVER", "score NEVER", "signals NEVER", "trusted ALWAYS");
            assertThat(applied(migrate(flyway))).isEmpty(); // nothing left to do
        }
    }

    @Test
    void aDatabaseMadeByPythonIsBaselinedAndKeepsItsSchema() throws SQLException {
        try (var db = new TestDatabase(); var reference = new TestDatabase()) {
            db.execute(PYTHON_MIGRATE);
            db.execute("INSERT INTO scans (email_sha256, sender_domain, verdict, score, signals) VALUES ('" + sha('a')
                    + "', 'bank.test', 'phishing', 80, '" + LOOKALIKE + "')");
            var before = db.schema();
            assertThat(applied(migrate(db))).containsExactly("1", "2", "3", "4"); // baselined at 0
            assertThat(db.column("SELECT version || ' ' || type FROM flyway_schema_history ORDER BY installed_rank"))
                    .containsExactly("0 BASELINE", "1 SQL", "2 JDBC", "3 SQL", "4 SQL");
            assertThat(db.schema()).isEqualTo(before);
            reference.execute(PYTHON_MIGRATE);
            assertThat(db.schema()).isEqualTo(reference.schema());
            assertThat(db.column("SELECT trusted::text FROM scans")).containsExactly("true");
        }
    }

    @Test
    void theOldSchemaIsUpgraded() throws SQLException {
        try (var db = new TestDatabase(); var reference = new TestDatabase()) {
            db.execute(OLD_SCHEMA);
            db.execute("INSERT INTO scans (email_sha256, sender_domain, verdict, score, signals) VALUES ('" + sha('a')
                    + "', 'bank.test', 'phishing', 80, '" + LOOKALIKE + "'), ('" + sha('b')
                    + "', 'bank.test', 'phishing', 80, '" + DMARC + "')");
            migrate(db);
            reference.execute(PYTHON_MIGRATE);
            assertThat(db.schema()).isEqualTo(reference.schema()); // trusted added, the new index built, the old one gone
            assertThat(db.column("SELECT email_sha256 || ' ' || trusted FROM scans ORDER BY id"))
                    .containsExactly(sha('a') + " true", sha('b') + " false");
        }
    }

    // test_migration_changes_the_first_rule_once
    @Test
    void theFirstRuleIsChangedForTheOldRowsToo() throws SQLException {
        try (var db = new TestDatabase(); var reference = new TestDatabase()) {
            db.execute(FIRST_RULE);
            db.execute("INSERT INTO scans (email_sha256, sender_domain, verdict, score, signals) VALUES"
                    + " ('" + sha('a') + "', 'bank.test', 'phishing', 100, '" + DMARC + "'),"
                    + " ('" + sha('b') + "', 'bank.test', 'phishing', 35, '" + LOOKALIKE + "')," // raised in an outage
                    + " ('" + sha('c') + "', 'bank.test', 'phishing', 55, '[{\"id\": \"sender.lookalike_domain\", \"weight\": 35},"
                    + " {\"id\": \"history.domain_flagged\", \"weight\": 20}]'),"
                    + " ('" + sha('d') + "', 'bank.test', 'phishing', 50, '" + LOOKALIKE + "')");
            assertThat(db.column("SELECT count(*) FROM scans WHERE trusted")).containsExactly("4");
            assertThat(applied(migrate(db))).containsExactly("1", "2", "3", "4");
            reference.execute(PYTHON_MIGRATE);
            assertThat(db.schema()).isEqualTo(reference.schema()); // the index was rebuilt by V4 and is valid
            assertThat(db.column("SELECT email_sha256 FROM scans WHERE trusted")).containsExactly(sha('d'));
            db.execute("DELETE FROM scans WHERE email_sha256 = '" + sha('d') + "'");
            db.ensureAppLogin();
            try (var store = store(db.env())) {
                assertThat(store.trustedFlagShas("bank.test", sha('e'), 5)).isEmpty(); // the later rows don't keep the flag
            }
        }
    }

    // test_migration_replaces_the_first_partial_index
    @Test
    void theFirstPartialIndexIsReplaced() throws SQLException {
        try (var db = new TestDatabase(); var reference = new TestDatabase()) {
            db.execute(FIRST_RULE[0], FIRST_RULE[1],
                    // as 65fd4ab built it on RDS: no SHA in the key, and an unordered LIMIT query
                    "CREATE INDEX scans_trusted_flags ON scans (sender_domain) INCLUDE (email_sha256) WHERE verdict = 'phishing' AND trusted");
            migrate(db);
            reference.execute(PYTHON_MIGRATE);
            assertThat(db.schema()).isEqualTo(reference.schema());
            assertThat(db.column("SELECT coalesce(to_regclass('scans_trusted_flags')::text, 'gone')")).containsExactly("gone");
        }
    }

    // test_the_previous_version_works_on_the_new_schema: during a rollout the older app keeps writing and counting
    @Test
    void thePreviousVersionsStatementsWorkOnTheNewSchema() throws SQLException {
        try (var db = new TestDatabase()) {
            migrate(db);
            db.ensureAppLogin();
            db.execute("INSERT INTO scans (email_sha256, sender_domain, verdict, score, signals) VALUES ('" + sha('a')
                    + "', 'bank.test', 'phishing', 80, '" + LOOKALIKE + "'::jsonb)");
            assertThat(db.column("SELECT count(*) FROM scans WHERE sender_domain = 'bank.test' AND verdict = 'phishing'"
                    + " AND email_sha256 <> '" + sha('b') + "' AND (signals @> '[{\"id\": \"auth.dmarc_pass\"}]'::jsonb"
                    + " OR signals @> '[{\"id\": \"sender.lookalike_domain\"}]'::jsonb)")).containsExactly("1");
            try (var store = store(db.env())) {
                assertThat(store.trustedFlagShas("bank.test", sha('b'), 5)).containsExactly(sha('a')); // trusted for the new one
            }
        }
    }

    // test_pool_reuses_its_connection_and_reconnects_after_a_drop
    @Test
    void thePoolReconnectsAfterItsConnectionsAreDropped() throws Exception {
        try (var db = new TestDatabase()) {
            migrate(db);
            db.ensureAppLogin();
            try (var store = store(db.env())) {
                assertThat(store.latest(1)).isEmpty();
                db.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'phishdet_app' AND datname = '"
                        + db.name + "'");
                Thread.sleep(600); // past Hikari's 500 ms window in which a returned connection isn't checked again
                assertThat(store.latest(1)).isEmpty(); // a dropped connection is replaced, not handed out
            }
        }
    }

    @Test
    void anInterruptedIndexBuildIsRebuiltWhenTheFailedEntryIsDeletedAndMigrateRunsAgain() throws SQLException {
        try (var db = new TestDatabase()) {
            migrate(db);
            db.execute("UPDATE pg_index SET indisvalid = false WHERE indexrelid = to_regclass('scans_trusted_flag_shas')",
                    // The README's runbook after V2 failed: its failed entry is deleted, and V3 and V4 never ran.
                    "DELETE FROM flyway_schema_history WHERE version IN ('2', '3', '4')");
            assertThat(applied(migrate(db))).containsExactly("2", "3", "4");
            assertThat(db.column("SELECT indisvalid::text FROM pg_index WHERE indexrelid = to_regclass('scans_trusted_flag_shas')"))
                    .containsExactly("true");
        }
    }

    @Test
    void twoMigrateJobsAtOnceOnAFullTableFinishWithoutADeadlock() throws Exception {
        try (var db = new TestDatabase()) {
            db.execute(OLD_SCHEMA);
            db.execute(fill(180_000), campaign(20_000));
            var pool = Executors.newFixedThreadPool(2);
            try {
                var jobs = new ArrayList<Future<MigrateResult>>();
                for (int i = 0; i < 2; i++) {
                    Callable<MigrateResult> job = () -> migrate(db);
                    jobs.add(pool.submit(job));
                }
                var results = new ArrayList<List<String>>();
                for (var job : jobs) {
                    results.add(applied(job.get()));
                }
                assertThat(results).containsExactlyInAnyOrder(List.of("1", "2", "3", "4"), List.of());
            } finally {
                pool.shutdownNow();
            }
            assertThat(db.column("SELECT count(*) FROM scans WHERE trusted")).containsExactly("20000");
            assertThat(db.column("SELECT indisvalid::text FROM pg_index WHERE indexrelid = to_regclass('scans_trusted_flag_shas')"))
                    .containsExactly("true");
        }
    }

    @Test
    void theApiLoginMayOnlyReadAndAddRows() throws SQLException {
        try (var db = new TestDatabase()) {
            migrate(db);
            try (var app = db.app(); var statement = app.createStatement()) {
                statement.execute("INSERT INTO scans (email_sha256, sender_domain, verdict, score, signals) VALUES ('" + sha('a')
                        + "', 'x.test', 'phishing', 80, '[]')");
                assertThat(statement.executeQuery("SELECT count(*) FROM scans").next()).isTrue();
                for (var forbidden : List.of("UPDATE scans SET score = 0", "DELETE FROM scans", "TRUNCATE scans",
                        "CREATE TABLE other (id int)", "CREATE TEMP TABLE t (i int)", "DROP TABLE scans",
                        "ALTER TABLE scans ADD COLUMN x int",
                        "CREATE INDEX x ON scans (score)", "INSERT INTO scans (email_sha256, verdict, score, signals, trusted)"
                                + " VALUES ('" + sha('b') + "', 'phishing', 1, '[]', true)")) {
                    assertThatThrownBy(() -> statement.execute(forbidden)).as(forbidden).isInstanceOf(SQLException.class);
                }
            }
        }
    }

    private static PostgresScanStore store(Env env) {
        return new PostgresScanStore(new HikariDataSource(AppConfig.hikari(env)));
    }

    /**
     * The column {@code trusted} gives what {@code is_trusted_flag} in phishing_detector/checks/history.py gives, one
     * condition per row (signal, score, a flag by the history); the query adds the domain and the verdict.
     */
    @Test
    void theStoreRecordsListsAndAppliesThePoisoningRule() throws SQLException {
        try (var db = new TestDatabase()) {
            migrate(db);
            db.ensureAppLogin();
            try (var store = store(db.env())) {
                var row = new ScanRow(sha('a'), "examplebank.test", "phishing", 80, List.of(new Signal("links.ip_host", 30)));
                assertThat(store.insert(row)).isFalse(); // a forged From: doesn't count
                assertThat(store.insert(new ScanRow(sha('a'), "examplebank.test", "phishing", 80,
                        List.of(new Signal("auth.dmarc_pass", 0))))).isFalse(); // nor does a DMARC pass in the file
                var lookalike = new Signal("sender.lookalike_domain", 35);
                assertThat(store.insert(new ScanRow(sha('a'), "examplebank.test", "phishing", 49, List.of(lookalike)))).isFalse();
                assertThat(store.insert(new ScanRow(sha('a'), "examplebank.test", "phishing", 80,
                        List.of(lookalike, new Signal("history.domain_flagged", 20))))).isFalse();
                assertThat(store.trustedFlagShas("examplebank.test", sha('b'), 5)).isEmpty();
                assertThat(store.insert(new ScanRow(sha('a'), "examplebank.test", "phishing", 80, List.of(lookalike)))).isTrue();
                assertThat(store.insert(new ScanRow(sha('c'), "examplebank.test", "phishing", 50,
                        List.of(lookalike, new Signal("auth.dmarc_pass", 0))))).isTrue();
                assertThat(store.trustedFlagShas("examplebank.test", sha('b'), 5)).containsExactly(sha('a'), sha('c'));
                assertThat(store.trustedFlagShas("examplebank.test", sha('a'), 5)).containsExactly(sha('c')); // not itself
                store.insert(new ScanRow(sha('d'), "examplebank.test", "suspicious", 80, List.of(lookalike)));
                assertThat(store.trustedFlagShas("examplebank.test", sha('b'), 5)).hasSize(2); // only phishing counts
                store.insert(new ScanRow(sha('e'), null, "likely_legitimate", 0, List.of()));
                var latest = store.latest(2);
                assertThat(latest).extracting(ScanStore.StoredScan::verdict).containsExactly("likely_legitimate", "suspicious");
                assertThat(latest.getFirst().senderDomain()).isNull();
                assertThat(latest.get(1).signalIds()).containsExactly("sender.lookalike_domain");
                assertThat(latest.getFirst().scannedAt().getOffset()).isEqualTo(ZoneOffset.UTC);
                var stored = db.column("SELECT signals::text FROM scans WHERE email_sha256 = '" + sha('c') + "'");
                assertThat(stored).containsExactly("[{\"id\": \"sender.lookalike_domain\", \"weight\": 35}, {\"id\": \"auth.dmarc_pass\", \"weight\": 0}]"); // ids and weights only
            }
        }
    }

    @Test
    void theCountStopsAtTheCap() throws SQLException {
        try (var db = new TestDatabase()) {
            migrate(db);
            db.ensureAppLogin();
            try (var store = store(db.env())) {
                for (int i = 0; i < ScanStore.FLAG_SHAS + 3; i++) {
                    store.insert(new ScanRow("%064x".formatted(i), "hot.test", "phishing", 70, List.of(new Signal("sender.lookalike_domain", 35))));
                }
                assertThat(store.trustedFlagShas("hot.test", sha('f'), ScanStore.FLAG_SHAS)).hasSize(ScanStore.FLAG_SHAS);
            }
        }
    }

    @Test
    void thePoolSetsTheStatementTimeoutAndReportsADownDatabaseWithinSeconds() throws SQLException {
        try (var db = new TestDatabase()) {
            migrate(db);
            db.ensureAppLogin();
            try (var pool = new HikariDataSource(AppConfig.hikari(db.env())); var connection = pool.getConnection();
                    var statement = connection.createStatement(); var rows = statement.executeQuery("SHOW statement_timeout")) {
                rows.next();
                assertThat(rows.getString(1)).isEqualTo("3s");
            }
        }
        var values = new java.util.HashMap<>(Map.of("DB_HOST", TestDatabase.host(), "DB_PORT", "9", "DB_NAME", "none",
                "DB_USER", "u", "DB_PASSWORD", "p", "DB_SSLMODE", "disable"));
        try (var store = store(new Env(values))) {
            long started = System.nanoTime();
            assertThatThrownBy(() -> store.trustedFlagShas("x.test", sha('a'), 5)).isInstanceOf(RuntimeException.class);
            assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(5));
        }
    }

    // test_history_query_uses_the_partial_index_whatever_the_statistics
    @Test
    void theQueriesUseTheirIndexesUnderCustomAndGenericPlans() throws SQLException {
        try (var db = new TestDatabase()) {
            migrate(db);
            db.execute(fill(20_000), campaign(20_000), "ANALYZE scans");
            try (var owner = db.owner()) {
                for (var state : List.of("visibility map empty", "after VACUUM")) {
                    // Custom plans: planned with the values, as pgJDBC's first four executions are.
                    for (var domain : List.of("hot.test", "spoofed.test", "quiet7.test", "unknown.test")) {
                        assertThat(plan(owner, PostgresScanStore.TRUSTED_FLAGS_SQL, domain, sha('f'), 5))
                                .as("%s, %s", state, domain).contains("Index Only Scan scans_trusted_flag_shas");
                    }
                    // The generic plan, which a server-side prepared statement may switch to from the fifth execution.
                    assertThat(genericPlan(db, PostgresScanStore.TRUSTED_FLAGS_SQL)).as(state)
                            .contains("Index Only Scan scans_trusted_flag_shas");
                    for (var latest : List.of(plan(owner, PostgresScanStore.LATEST_SQL, 20),
                            genericPlan(db, PostgresScanStore.LATEST_SQL))) {
                        assertThat(latest).as(state).contains("Index Scan scans_pkey Backward");
                    }
                    db.execute("VACUUM scans");
                }
                try (var statement = owner.prepareStatement(PostgresScanStore.TRUSTED_FLAGS_SQL)) {
                    statement.setString(1, "spoofed.test");
                    statement.setString(2, sha('f'));
                    statement.setInt(3, 5);
                    assertThat(statement.executeQuery().next()).isFalse(); // spoofed phishing is never trusted
                }
            }
        }
    }

    /** EXPLAIN (GENERIC_PLAN) of a statement with ? placeholders: the plan that doesn't depend on the values. */
    private static List<String> genericPlan(TestDatabase db, String sql) throws SQLException {
        var numbered = new StringBuilder();
        int n = 0;
        for (char c : sql.toCharArray()) {
            numbered.append(c == '?' ? "$" + (++n) : String.valueOf(c));
        }
        try (var connection = db.ownerSimpleProtocol(); var statement = connection.createStatement();
                var rows = statement.executeQuery("EXPLAIN (GENERIC_PLAN, FORMAT JSON) " + numbered)) {
            rows.next();
            var found = new ArrayList<String>();
            walk(JsonMapper.shared().readTree(rows.getString(1)).get(0).path("Plan"), found);
            return found;
        }
    }

    private static List<String> plan(Connection connection, String sql, Object... params) throws SQLException {
        var found = new ArrayList<String>();
        walk(explain(connection, sql, params).path("Plan"), found);
        return found;
    }

    private static JsonNode explain(Connection connection, String sql, Object... params) throws SQLException {
        try (var statement = connection.prepareStatement("EXPLAIN (FORMAT JSON) " + sql)) {
            for (int i = 0; i < params.length; i++) {
                statement.setObject(i + 1, params[i]);
            }
            try (var rows = statement.executeQuery()) {
                rows.next();
                return JsonMapper.shared().readTree(rows.getString(1)).get(0);
            }
        }
    }

    private static void walk(JsonNode node, List<String> found) {
        var entry = node.path("Node Type").asString() + " " + node.path("Index Name").asString("");
        found.add(node.has("Scan Direction") && node.path("Scan Direction").asString().equals("Backward") ? entry + " Backward" : entry);
        for (var child : node.path("Plans")) {
            walk(child, found);
        }
    }
}
