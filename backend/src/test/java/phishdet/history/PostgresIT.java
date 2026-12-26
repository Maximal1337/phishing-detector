package phishdet.history;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.time.Duration;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.output.MigrateResult;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.CannotGetJdbcConnectionException;

import com.zaxxer.hikari.HikariDataSource;

import phishdet.account.Account;
import phishdet.account.Role;
import phishdet.config.AppConfig;
import phishdet.config.Env;
import phishdet.history.ScanStore.ScanRow;
import phishdet.history.ScanStore.Signal;
import phishdet.detector.DetectorClient;
import phishdet.log.EventLog;
import phishdet.migrate.MigrationRunner;
import phishdet.testing.FakeDetector;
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

    /** V1 to V4 only: the schema before organisations, which is also what the submitted app's migrate() made. */
    private static MigrateResult migrateTo4(TestDatabase db) {
        return migrateTo4(db.env());
    }

    private static MigrateResult migrateTo4(Env env) {
        var full = MigrationRunner.flyway(env, "phishdet-it");
        return Flyway.configure().configuration(full.getConfiguration()).target("4").load().migrate();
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
            assertThat(applied(migrateTo4(flyway))).containsExactly("1", "2", "3", "4");
            python.execute(PYTHON_MIGRATE);
            assertThat(flyway.schema()).isEqualTo(python.schema()); // same columns, generated expression and index
            assertThat(flyway.column("SELECT column_name || ' ' || is_generated FROM information_schema.columns"
                    + " WHERE table_name = 'scans' ORDER BY ordinal_position")).containsExactly("id NEVER", "scanned_at NEVER",
                    "email_sha256 NEVER", "sender_domain NEVER", "verdict NEVER", "score NEVER", "signals NEVER", "trusted ALWAYS");
            assertThat(applied(migrateTo4(flyway))).isEmpty(); // nothing left to do
        }
    }

    @Test
    void aDatabaseMadeByPythonIsBaselinedAndKeepsItsSchema() throws SQLException {
        try (var db = new TestDatabase(); var reference = new TestDatabase()) {
            db.execute(PYTHON_MIGRATE);
            db.execute("INSERT INTO scans (email_sha256, sender_domain, verdict, score, signals) VALUES ('" + sha('a')
                    + "', 'bank.test', 'phishing', 80, '" + LOOKALIKE + "')");
            var before = db.schema();
            assertThat(applied(migrateTo4(db))).containsExactly("1", "2", "3", "4"); // baselined at 0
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
            migrateTo4(db);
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
            assertThat(applied(migrateTo4(db))).containsExactly("1", "2", "3", "4");
            reference.execute(PYTHON_MIGRATE);
            assertThat(db.schema()).isEqualTo(reference.schema()); // the index was rebuilt by V4 and is valid
            assertThat(db.column("SELECT email_sha256 FROM scans WHERE trusted")).containsExactly(sha('d'));
        }
    }

    // test_migration_replaces_the_first_partial_index
    @Test
    void theFirstPartialIndexIsReplaced() throws SQLException {
        try (var db = new TestDatabase(); var reference = new TestDatabase()) {
            db.execute(FIRST_RULE[0], FIRST_RULE[1],
                    // as 65fd4ab built it on RDS: no SHA in the key, and an unordered LIMIT query
                    "CREATE INDEX scans_trusted_flags ON scans (sender_domain) INCLUDE (email_sha256) WHERE verdict = 'phishing' AND trusted");
            migrateTo4(db);
            reference.execute(PYTHON_MIGRATE);
            assertThat(db.schema()).isEqualTo(reference.schema());
            assertThat(db.column("SELECT coalesce(to_regclass('scans_trusted_flags')::text, 'gone')")).containsExactly("gone");
        }
    }

    // --- organisations: V5__scans_by_organisation.sql and the store ----------------------------------------------------

    private static final Account ANNA = new Account("sub-1", "acme", "anna", Role.EMPLOYEE);
    private static final Account OLGA = new Account("sub-2", "acme", "olga", Role.ADMIN);
    private static final Account GUS = new Account("sub-3", "globex", "gus", Role.ADMIN);
    /** Another organisation's person with the same login as acme's. */
    private static final Account OTHER_ANNA = new Account("sub-4", "globex", "anna", Role.EMPLOYEE);

    private static ScanRow flag(char sha) {
        return new ScanRow(sha(sha), "bank.test", "phishing", 80, List.of(new Signal("sender.lookalike_domain", 35)));
    }

    @Test
    void theSchemaHasFiveMigrationsAndANewIndexPerQuestion() throws SQLException {
        try (var db = new TestDatabase()) {
            assertThat(applied(migrate(db))).containsExactly("1", "2", "3", "4", "5");
            assertThat(db.column("SELECT indexrelid::regclass::text FROM pg_index WHERE indrelid = 'scans'::regclass AND indisvalid"))
                    .containsExactlyInAnyOrder("scans_pkey", "scans_org_flags", "scans_org_latest", "scans_login_latest");
            for (var author : List.of("'acme', NULL", "NULL, 'anna'", "'Acme', 'anna'", "'ac:me', 'anna'", "'acme', 'an@na'", "'', ''")) {
                assertThatThrownBy(() -> db.execute("INSERT INTO scans (org, login, email_sha256, verdict, score, signals) VALUES ("
                        + author + ", '" + sha('a') + "', 'phishing', 1, '[]')")).as(author).isInstanceOf(SQLException.class);
            }
        }
    }

    /** Rows from before the organisations stay invisible and flag nothing until the owner gives them to a person. */
    @Test
    void oldRowsAreNobodysUntilTheOwnerGivesThemAway() throws SQLException {
        try (var db = new TestDatabase()) {
            migrateTo4(db);
            db.execute("INSERT INTO scans (email_sha256, sender_domain, verdict, score, signals) VALUES ('" + sha('a')
                    + "', 'bank.test', 'phishing', 80, '" + LOOKALIKE + "')");
            assertThat(applied(migrate(db))).containsExactly("5");
            try (var pool = pool(db)) {
                var store = new PostgresScanStore(pool);
                assertThat(store.latest(OLGA, 10)).isEmpty();
                assertThat(store.trustedFlagShas(OLGA, "bank.test", sha('b'), 5)).isEmpty();
                db.execute("UPDATE scans SET org = 'acme', login = 'anna' WHERE org IS NULL"); // the README's command
                assertThat(store.latest(ANNA, 10)).hasSize(1);
                assertThat(store.trustedFlagShas(OLGA, "bank.test", sha('b'), 5)).containsExactly(sha('a'));
                assertThat(store.latest(GUS, 10)).isEmpty();
            }
        }
    }

    /**
     * The same with an owner like the one on RDS. The other tests' owner is a superuser, whom no policy ever binds; this one
     * would see no row if V5 said FORCE instead of ENABLE.
     */
    @Test
    void anOwnerWhoIsNoSuperuserMigratesAndGivesTheOldRowsAway() throws SQLException {
        try (var db = new TestDatabase()) {
            db.execute("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'it_owner') THEN"
                    + " CREATE ROLE it_owner LOGIN CREATEROLE PASSWORD '" + TestDatabase.APP_PASSWORD + "'; END IF; END $$",
                    "ALTER DATABASE " + db.name + " OWNER TO it_owner");
            var settings = new HashMap<>(db.env().values());
            settings.put("DB_MIGRATION_USER", "it_owner");
            settings.put("DB_MIGRATION_PASSWORD", TestDatabase.APP_PASSWORD);
            migrateTo4(new Env(settings));
            db.execute("INSERT INTO scans (email_sha256, verdict, score, signals) VALUES ('" + sha('a') + "', 'phishing', 80, '[]')");
            assertThat(applied(MigrationRunner.flyway(new Env(settings), "phishdet-it").migrate())).containsExactly("5");
            db.execute("SET ROLE it_owner", "UPDATE scans SET org = 'acme', login = 'anna' WHERE org IS NULL");
            assertThat(db.column("SELECT org || ' ' || login FROM scans")).containsExactly("acme anna");
        }
    }

    @Test
    void everyMethodOfTheStoreStaysInItsOrganisation() throws SQLException {
        try (var db = new TestDatabase()) {
            migrate(db);
            try (var pool = pool(db)) {
                var store = new PostgresScanStore(pool);
                store.insert(ANNA, flag('a'));
                store.insert(OLGA, flag('b'));
                store.insert(OTHER_ANNA, flag('c'));
                assertThat(db.column("SELECT org || ' ' || login || ' ' || left(email_sha256, 1) FROM scans ORDER BY id"))
                        .containsExactly("acme anna a", "acme olga b", "globex anna c");
                assertThat(store.trustedFlagShas(ANNA, "bank.test", sha('f'), 5)).containsExactly(sha('a'), sha('b'));
                assertThat(store.trustedFlagShas(GUS, "bank.test", sha('f'), 5)).containsExactly(sha('c'));
                assertThat(store.latest(ANNA, 10)).as("an employee: the own scans").extracting(ScanStore.StoredScan::emailSha256)
                        .containsExactly(sha('a'));
                assertThat(store.latest(OLGA, 10)).as("the whole organisation").extracting(ScanStore.StoredScan::scannedBy)
                        .containsExactly("olga", "anna");
                assertThat(store.latest(OTHER_ANNA, 10)).extracting(ScanStore.StoredScan::emailSha256).containsExactly(sha('c'));
            }
        }
    }

    /** Each of the two guards alone: the policy without the statements' org, and their org without the policy. */
    @Test
    void thePolicyAndTheStatementsEachKeepOrganisationsApartAlone() throws SQLException {
        try (var db = new TestDatabase()) {
            migrate(db);
            db.execute("INSERT INTO scans (org, login, email_sha256, sender_domain, verdict, score, signals) VALUES"
                    + " ('acme', 'anna', '" + sha('a') + "', 'bank.test', 'phishing', 80, '" + LOOKALIKE + "'),"
                    + " ('globex', 'gus', '" + sha('c') + "', 'bank.test', 'phishing', 80, '" + LOOKALIKE + "')");
            try (var app = db.app()) {
                inOrg(app, "acme");
                var withoutOrg = PostgresScanStore.LATEST_OF_ORG_SQL.replace("WHERE org = ? ", "");
                try (var latest = app.prepareStatement(withoutOrg)) {
                    latest.setInt(1, 10);
                    assertThat(shas(latest)).containsExactly(sha('a'));
                }
                try (var flags = app.prepareStatement(PostgresScanStore.TRUSTED_FLAGS_SQL.replace("org = ? AND ", ""))) {
                    flags.setString(1, "bank.test");
                    flags.setString(2, sha('f'));
                    flags.setInt(3, 5);
                    assertThat(shas(flags)).containsExactly(sha('a'));
                }
                assertThatThrownBy(() -> app.createStatement().execute("INSERT INTO scans (org, login, email_sha256, verdict, score,"
                        + " signals) VALUES ('globex', 'gus', '" + sha('d') + "', 'phishing', 1, '[]')"))
                        .as("a row for another organisation").isInstanceOfSatisfying(SQLException.class,
                                refused -> assertThat(refused.getSQLState()).isEqualTo("42501"));
            }
            var owner = new HashMap<>(db.env().values()); // the owner sees every row: the policy doesn't bind it
            owner.put("DB_USER", owner.get("DB_MIGRATION_USER"));
            owner.put("DB_PASSWORD", owner.get("DB_MIGRATION_PASSWORD"));
            try (var pool = new HikariDataSource(AppConfig.hikari(new Env(owner)))) {
                var store = new PostgresScanStore(pool);
                assertThat(store.latest(OLGA, 10)).extracting(ScanStore.StoredScan::emailSha256).containsExactly(sha('a'));
                assertThat(store.latest(OTHER_ANNA, 10)).isEmpty();
                assertThat(store.trustedFlagShas(GUS, "bank.test", sha('f'), 5)).containsExactly(sha('c'));
            }
        }
    }

    /** The organisation ends with the store's transaction: a later statement that forgets it fails, never shows the last one's. */
    @Test
    void theNextUserOfAPooledConnectionInheritsNoOrganisation() throws SQLException {
        try (var db = new TestDatabase()) {
            migrate(db);
            db.ensureAppLogin();
            var one = AppConfig.hikari(db.env());
            one.setMaximumPoolSize(1);
            try (var pool = new HikariDataSource(one)) {
                new PostgresScanStore(pool).insert(ANNA, flag('a'));
                try (var next = pool.getConnection(); var statement = next.createStatement()) {
                    assertThatThrownBy(() -> statement.execute("SELECT count(*) FROM scans")).isInstanceOf(SQLException.class);
                }
            }
        }
    }

    /** Sets the organisation for this connection's transaction, as PostgresScanStore.inOrg does. */
    private static void inOrg(Connection connection, String org) throws SQLException {
        connection.setAutoCommit(false);
        try (var setting = connection.prepareStatement("SELECT set_config('app.org', ?, true)")) {
            setting.setString(1, org);
            setting.execute();
        }
    }

    private static List<String> shas(PreparedStatement query) throws SQLException {
        var found = new ArrayList<String>();
        try (var rows = query.executeQuery()) {
            while (rows.next()) {
                found.add(rows.getString("email_sha256"));
            }
        }
        return found;
    }

    /**
     * Forgetting the organisation is an error, never an empty history. (On a connection used before, PostgreSQL finds the
     * setting's empty value only when it checks a row, so there an empty table answers with no rows, which is true.)
     */
    @Test
    void aStatementOutsideAnOrganisationIsAnError() throws SQLException {
        try (var db = new TestDatabase()) {
            migrate(db);
            var statements = List.of("SELECT count(*) FROM scans", "SELECT email_sha256 FROM scans WHERE org = 'acme' ORDER BY id DESC LIMIT 5",
                    "INSERT INTO scans (email_sha256, sender_domain, verdict, score, signals) VALUES ('" + sha('e') + "', 'x.test', 'phishing', 1, '[]')");
            for (boolean rows : List.of(false, true)) {
                for (var sql : statements) {
                    try (var app = db.app(); var statement = app.createStatement()) {
                        assertThatThrownBy(() -> statement.execute(sql)).as("rows %s, a new connection: %s", rows, sql).isInstanceOf(SQLException.class);
                        inOrg(app, "acme");
                        statement.execute("SELECT count(*) FROM scans");
                        app.commit();
                        app.setAutoCommit(true); // the connection's next user
                        if (rows || sql.startsWith("INSERT")) {
                            assertThatThrownBy(() -> statement.execute(sql)).as("rows %s, a used connection: %s", rows, sql).isInstanceOf(SQLException.class);
                        }
                    }
                }
                db.execute("INSERT INTO scans (org, login, email_sha256, verdict, score, signals) VALUES ('acme', 'anna', '"
                        + sha('a') + "', 'phishing', 1, '[]')");
            }
        }
    }

    /** The version before the organisations fails loudly on this schema: it never shows or adds a row. */
    @Test
    void thePreviousVersionsStatementsFail() throws SQLException {
        try (var db = new TestDatabase()) {
            migrate(db);
            db.execute("INSERT INTO scans (org, login, email_sha256, sender_domain, verdict, score, signals) VALUES ('acme', 'anna', '"
                    + sha('a') + "', 'bank.test', 'phishing', 80, '" + LOOKALIKE + "')");
            for (var sql : List.of("SELECT email_sha256 FROM scans WHERE sender_domain = 'bank.test' AND verdict = 'phishing' AND trusted"
                    + " AND email_sha256 <> 'x' ORDER BY email_sha256 LIMIT 5",
                    "SELECT id, scanned_at, email_sha256, sender_domain, verdict, score, signals FROM scans ORDER BY id DESC LIMIT 20",
                    "INSERT INTO scans (email_sha256, sender_domain, verdict, score, signals) VALUES ('" + sha('b')
                            + "', 'x.test', 'phishing', 1, '[]') RETURNING trusted")) {
                try (var app = db.app(); var statement = app.createStatement()) {
                    assertThatThrownBy(() -> statement.execute(sql)).as(sql).isInstanceOf(SQLException.class);
                }
            }
            assertThat(db.column("SELECT count(*) FROM scans")).containsExactly("1");
        }
    }

    // test_pool_reuses_its_connection_and_reconnects_after_a_drop
    @Test
    void thePoolReconnectsAfterItsConnectionsAreDropped() throws Exception {
        try (var db = new TestDatabase()) {
            migrate(db);
            try (var pool = pool(db)) {
                var store = new PostgresScanStore(pool);
                assertThat(store.latest(ANNA, 1)).isEmpty();
                db.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'phishdet_app' AND datname = '"
                        + db.name + "'");
                Thread.sleep(600); // past Hikari's 500 ms window in which a returned connection isn't checked again
                assertThat(store.latest(ANNA, 1)).isEmpty(); // a dropped connection is replaced, not handed out
            }
        }
    }

    @Test
    void anInterruptedIndexBuildIsRebuiltWhenTheFailedEntryIsDeletedAndMigrateRunsAgain() throws SQLException {
        try (var db = new TestDatabase()) {
            migrateTo4(db);
            db.execute("UPDATE pg_index SET indisvalid = false WHERE indexrelid = to_regclass('scans_trusted_flag_shas')",
                    // The README's runbook after V2 failed: its failed entry is deleted, and V3 and V4 never ran.
                    "DELETE FROM flyway_schema_history WHERE version IN ('2', '3', '4')");
            assertThat(applied(migrateTo4(db))).containsExactly("2", "3", "4");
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
                    Callable<MigrateResult> job = () -> migrateTo4(db);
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
            for (var forbidden : List.of("UPDATE scans SET score = 0", "UPDATE scans SET org = 'globex'", "DELETE FROM scans",
                    "TRUNCATE scans", "DROP TABLE scans", "ALTER TABLE scans ADD COLUMN x int",
                    "ALTER TABLE scans DISABLE ROW LEVEL SECURITY", "DROP POLICY scans_of_one_organisation ON scans",
                    "CREATE INDEX x ON scans (score)", "CREATE TABLE other (id int)", "CREATE TEMP TABLE t (i int)")) {
                try (var app = db.app(); var statement = app.createStatement()) {
                    inOrg(app, "acme"); // without it the policy's own error would come first
                    assertThatThrownBy(() -> statement.execute(forbidden)).as(forbidden).isInstanceOfSatisfying(SQLException.class,
                            refused -> assertThat(refused.getSQLState()).isEqualTo("42501"));
                }
            }
            try (var app = db.app(); var statement = app.createStatement()) {
                inOrg(app, "acme");
                assertThatThrownBy(() -> statement.execute("INSERT INTO scans (org, login, email_sha256, verdict, score, signals,"
                        + " trusted) VALUES ('acme', 'anna', '" + sha('b') + "', 'phishing', 1, '[]', true)"))
                        .as("trusted is computed, never given").isInstanceOf(SQLException.class);
            }
        }
    }

    /** The API's own pool, as its own login. */
    private static HikariDataSource pool(TestDatabase db) throws SQLException {
        db.ensureAppLogin();
        return new HikariDataSource(AppConfig.hikari(db.env()));
    }

    /**
     * The column {@code trusted} gives what {@code is_trusted_flag} in phishing_detector/checks/history.py gives, one
     * condition per row (signal, score, a flag by the history); the query adds the domain and the verdict.
     */
    @Test
    void theStoreRecordsListsAndAppliesThePoisoningRule() throws SQLException {
        try (var db = new TestDatabase()) {
            migrate(db);
            try (var pool = pool(db)) {
                var store = new PostgresScanStore(pool);
                var lookalike = new Signal("sender.lookalike_domain", 35);
                for (var row : List.of(
                        new ScanRow(sha('a'), "examplebank.test", "phishing", 80, List.of(new Signal("links.ip_host", 30))), // a forged From:
                        new ScanRow(sha('a'), "examplebank.test", "phishing", 80, List.of(new Signal("auth.dmarc_pass", 0))),
                        new ScanRow(sha('a'), "examplebank.test", "phishing", 49, List.of(lookalike)),
                        new ScanRow(sha('a'), "examplebank.test", "phishing", 80, List.of(lookalike, new Signal("history.domain_flagged", 20))),
                        new ScanRow(sha('d'), "examplebank.test", "suspicious", 80, List.of(lookalike)))) {
                    store.insert(ANNA, row);
                    assertThat(store.trustedFlagShas(ANNA, "examplebank.test", sha('b'), 5)).as(row.toString()).isEmpty();
                }
                store.insert(ANNA, new ScanRow(sha('a'), "examplebank.test", "phishing", 80, List.of(lookalike)));
                store.insert(ANNA, new ScanRow(sha('c'), "examplebank.test", "phishing", 50, List.of(lookalike, new Signal("auth.dmarc_pass", 0))));
                assertThat(store.trustedFlagShas(ANNA, "examplebank.test", sha('b'), 5)).containsExactly(sha('a'), sha('c'));
                assertThat(store.trustedFlagShas(ANNA, "examplebank.test", sha('a'), 5)).containsExactly(sha('c')); // not itself
                store.insert(ANNA, new ScanRow(sha('e'), null, "likely_legitimate", 0, List.of()));
                var latest = store.latest(ANNA, 2);
                assertThat(latest).extracting(ScanStore.StoredScan::verdict).containsExactly("likely_legitimate", "phishing");
                assertThat(latest.getFirst().senderDomain()).isNull();
                assertThat(latest.get(1).signalIds()).containsExactly("sender.lookalike_domain", "auth.dmarc_pass");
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
            try (var pool = pool(db)) {
                var store = new PostgresScanStore(pool);
                for (int i = 0; i < ScanStore.FLAG_SHAS + 3; i++) {
                    store.insert(ANNA, new ScanRow("%064x".formatted(i), "hot.test", "phishing", 70, List.of(new Signal("sender.lookalike_domain", 35))));
                }
                assertThat(store.trustedFlagShas(ANNA, "hot.test", sha('f'), ScanStore.FLAG_SHAS)).hasSize(ScanStore.FLAG_SHAS);
            }
        }
    }

    @Test
    void thePoolSetsItsSessionSettingsAndReportsADownDatabaseWithinSeconds() throws SQLException {
        try (var db = new TestDatabase(); var pool = pool(db); var connection = pool.getConnection()) {
            for (var setting : Map.of("statement_timeout", "3s", "plan_cache_mode", "force_custom_plan").entrySet()) {
                try (var statement = connection.createStatement(); var rows = statement.executeQuery("SHOW " + setting.getKey())) {
                    rows.next();
                    assertThat(rows.getString(1)).isEqualTo(setting.getValue());
                }
            }
        }
        var values = Map.of("DB_HOST", TestDatabase.host(), "DB_PORT", "9", "DB_NAME", "none", "DB_USER", "u", "DB_PASSWORD", "p",
                "DB_SSLMODE", "disable");
        try (var pool = new HikariDataSource(AppConfig.hikari(new Env(values)))) {
            var store = new PostgresScanStore(pool);
            long started = System.nanoTime();
            assertThatThrownBy(() -> store.trustedFlagShas(ANNA, "x.test", sha('a'), 5)).isInstanceOf(RuntimeException.class);
            assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(5));
        }
    }

    /** The made-up person passes the policy, and the first burst of requests finds every connection open. */
    @Test
    void theWarmUpAtStartReadsTheHistoryAndLeavesTheWholePoolOpen() throws Exception {
        try (var db = new TestDatabase()) {
            migrate(db);
            try (var pool = pool(db); var detector = new FakeDetector(); var log = EventLog.capture()) {
                new AppConfig().warmUp(new PostgresScanStore(pool), new DetectorClient(detector.url())).join(Duration.ofSeconds(30));
                assertThat(log.events("history_warmed_up")).singleElement().satisfies(e -> assertThat(e).containsEntry("error", null));
                assertThat(log.events("connections_opened")).singleElement().satisfies(e -> assertThat(e).containsEntry("error", null));
                assertThat(pool.getHikariPoolMXBean().getIdleConnections()).isEqualTo(8);
            }
        }
    }

    /** The pool has no ninth connection: that ends the opening after the pool's 3 s, and the eight are given back. */
    @Test
    void openingConnectionsStopsAtTheFirstThatFailsAndGivesTheOthersBack() throws Exception {
        try (var db = new TestDatabase(); var pool = pool(db)) {
            var store = new PostgresScanStore(pool);
            long started = System.nanoTime();
            assertThatThrownBy(() -> store.openConnections(20)).isInstanceOf(CannotGetJdbcConnectionException.class);
            assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(6));
            assertThat(pool.getHikariPoolMXBean().getIdleConnections()).isEqualTo(8);
        }
    }

    /** As the API's login, under the policy: a small organisation's questions never read a big one's rows. */
    @Test
    void eachQuestionUsesItsIndexNextToABigOrganisation() throws SQLException {
        try (var db = new TestDatabase()) {
            migrate(db);
            db.execute(fill(100_000), campaign(20_000), "UPDATE scans SET org = 'big', login = 'login' || (id % 3) WHERE org IS NULL",
                    fill(11), "UPDATE scans SET org = 'small', login = 'anna' WHERE org IS NULL", "ANALYZE scans");
            for (var state : List.of("visibility map empty", "after VACUUM")) {
                for (var org : List.of("big", "small", "unknown")) {
                    try (var app = db.app()) {
                        inOrg(app, org);
                        for (var domain : List.of("hot.test", "spoofed.test", "quiet7.test", "unknown.test")) {
                            assertThat(plan(app, PostgresScanStore.TRUSTED_FLAGS_SQL, org, domain, sha('f'), 5))
                                    .as("%s, %s, %s", state, org, domain).contains("Index Only Scan scans_org_flags");
                        }
                        if (org.equals("big")) {
                            continue; // most of the newest rows are its own: walking the primary key back is as good
                        }
                        assertThat(plan(app, PostgresScanStore.LATEST_OF_ORG_SQL, org, 20)).as("%s, %s", state, org)
                                .contains("Index Scan scans_org_latest Backward");
                        assertThat(plan(app, PostgresScanStore.LATEST_OF_LOGIN_SQL, org, "anna", 20)).as("%s, %s", state, org)
                                .contains("Index Scan scans_login_latest Backward");
                    }
                }
                db.execute("VACUUM scans");
            }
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
