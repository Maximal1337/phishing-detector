package phishdet.migrate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Duration;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;

import com.zaxxer.hikari.HikariDataSource;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import phishdet.config.AppConfig;
import phishdet.config.Env;
import phishdet.config.JdbcUrls;
import phishdet.log.EventLog;

/**
 * The migrate job and the API's pool against a PostgreSQL like the one on RDS (db-rds, made by src/test/rds-like.sh): TLS
 * with a certificate for the name db-rds, signed by an authority of its own; an owner who is no superuser; and at the
 * start of each test none of the app's roles, which belong to the whole server.
 */
@Tag("integration")
@Timeout(60) // also the longest that a refusal may take
class RdsLikeIT {

    private static final String OWNER = "rds_owner";
    private static final String OWNER_PASSWORD = "ci-only-owner";
    private static final String OTHER_NAME = "db-another-name"; // the same server under a name its certificate lacks

    private final URI server = URI.create(System.getenv("TEST_RDS_URL"));
    private final String database = "rds_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);

    private final String password = "App-" + UUID.randomUUID();

    @TempDir
    Path files;

    @BeforeEach
    void aDatabaseOfItsOwn() throws SQLException {
        superuser("CREATE DATABASE " + database + " OWNER " + OWNER);
    }

    @AfterEach
    void dropped() throws SQLException {
        superuser("DROP DATABASE IF EXISTS " + database + " WITH (FORCE)", "DROP ROLE IF EXISTS phishdet_app, phishdet_app_rw");
    }

    @Test
    void theJobMakesTheApisLoginAndANewPasswordReplacesTheOld() throws Exception {
        assertThat(query("SELECT count(*) FROM pg_roles WHERE rolname LIKE 'phishdet_app%'")).isEqualTo("0");
        migrated(env());
        assertThat(query("SELECT string_agg(version, ' ' ORDER BY installed_rank) FROM flyway_schema_history WHERE success"))
                .isEqualTo("1 2 3 4 5");
        assertThat(asApi("SELECT count(*) FROM scans", password)).isEqualTo("0");
        migrated(env());
        assertThat(asApi("SELECT count(*) FROM scans", password)).as("after a second run").isEqualTo("0");

        var changed = "New-" + UUID.randomUUID();
        migrated(env("APP_DB_PASSWORD", changed));
        assertThat(asApi("SELECT count(*) FROM scans", changed)).isEqualTo("0");
        assertThatThrownBy(() -> asApi("SELECT 1", password)).isInstanceOfSatisfying(SQLException.class,
                error -> assertThat(error.getSQLState()).isEqualTo("28P01"));
    }

    @Test
    void theLoginMayOnlyReadAndAddRows() throws Exception {
        migrated(env());
        assertThat(query("SELECT concat_ws(' ', rolcanlogin, rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls)"
                + " FROM pg_roles WHERE rolname = 'phishdet_app'")).isEqualTo("t f f f f f");
        assertThat(query("SELECT string_agg(roleid::regrole::text, ' ') FROM pg_auth_members"
                + " WHERE member = 'phishdet_app'::regrole"))
                .isEqualTo("phishdet_app_rw");
        assertThat(asApi("INSERT INTO scans (org, login, email_sha256, verdict, score, signals) VALUES ('acme', 'anna', '"
                + "a".repeat(64) + "', 'phishing', 80, '[]') RETURNING score", password)).isEqualTo("80");
        for (var forbidden : List.of("UPDATE scans SET score = 0", "DELETE FROM scans", "TRUNCATE scans", "DROP TABLE scans",
                "CREATE TABLE other (id int)", "CREATE TEMP TABLE t (i int)", "SELECT count(*) FROM flyway_schema_history",
                "CREATE ROLE other")) {
            assertThatThrownBy(() -> asApi(forbidden, password)).as(forbidden).isInstanceOfSatisfying(SQLException.class,
                    error -> assertThat(error.getSQLState()).isEqualTo("42501"));
        }
    }

    /** The server logs every statement (log_statement = all) and would store new passwords as MD5; the job logs its lines. */
    @Test
    void noLogHoldsThePassword() throws Exception {
        assertThat(migrated(env()).toString()).doesNotContain(password);
        assertThat(query("SELECT pg_read_file(pg_current_logfile())"))
                .contains("ALTER USER \"phishdet_app\" PASSWORD 'SCRAM-SHA-256$").doesNotContain(password);
    }

    @Test
    void jobsAtOnceTakeTurnsWithTheLogin() throws Exception {
        var login = server.getUserInfo().split(":", 2);
        MigrationRunner.flyway(env("DB_MIGRATION_USER", login[0], "DB_MIGRATION_PASSWORD", login[1]), "phishdet-it").migrate();
        try (var jobs = Executors.newFixedThreadPool(8)) {
            var together = new CyclicBarrier(8);
            var runs = Collections.nCopies(8, jobs).stream().map(pool -> pool.submit(() -> {
                try (var owner = connect(database)) {
                    together.await();
                    ApiLogin.set(owner, password);
                }
                return null;
            })).toList();
            for (var run : runs) {
                run.get();
            }
        }
        assertThat(asApi("SELECT count(*) FROM scans", password)).isEqualTo("0");
    }

    /** As in a compose volume from before the job made the login: the superuser made both roles, and is the owner. */
    @Test
    void aLoginMadeBeforeIsKeptAndGetsThePassword() throws Exception {
        superuser("CREATE ROLE phishdet_app_rw NOLOGIN",
                "CREATE ROLE phishdet_app LOGIN IN ROLE phishdet_app_rw PASSWORD 'before'");
        var login = server.getUserInfo().split(":", 2);
        migrated(env("DB_MIGRATION_USER", login[0], "DB_MIGRATION_PASSWORD", login[1]));
        assertThat(asApi("SELECT count(*) FROM scans", password)).isEqualTo("0");
    }

    @Test
    void anOwnerWhoMayNotSetTheLoginFailsTheJob() throws Exception {
        superuser("CREATE ROLE phishdet_app_rw NOLOGIN", "CREATE ROLE phishdet_app LOGIN");
        superuser("GRANT phishdet_app_rw TO " + OWNER + " WITH ADMIN OPTION");
        try (var log = EventLog.capture()) {
            assertThatThrownBy(() -> new MigrationRunner(env()).run(null)).isInstanceOf(IllegalStateException.class);
            assertThat(log.events("api_login_failed")).singleElement().satisfies(
                    line -> assertThat(line).containsEntry("sql_state", "42501"));
        }
    }

    @Test
    void theRightAuthorityAndNameConnectTheJobAndTheApi() throws Exception {
        var env = env();
        migrated(env);
        try (var pool = new HikariDataSource(AppConfig.hikari(env)); var connection = pool.getConnection();
                var statement = connection.createStatement();
                var rows = statement.executeQuery("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()")) {
            rows.next();
            assertThat(rows.getBoolean(1)).as("the API's connection is encrypted").isTrue();
        }
    }

    @Test
    void aForeignAuthorityIsRefused() throws Exception {
        refused(env("DB_SSLROOTCERT", certificate("foreign")), "TLS");
    }

    @Test
    void aForeignNameIsRefusedUnlessOnlyTheAuthorityIsChecked() throws Exception {
        refused(env("DB_HOST", OTHER_NAME), "TLS");
        migrated(env("DB_HOST", OTHER_NAME, "DB_SSLMODE", "verify-ca"));
    }

    @Test
    void aWrongPasswordIsRefusedAtOnceToo() throws Exception {
        assertThat(failure(env("DB_MIGRATION_PASSWORD", "wrong"))).containsEntry("reason", "user or password refused");
    }

    /** First nothing listens, then the database says that it is starting, then it is up. */
    @Test
    void theJobWaitsForADatabaseThatIsStillStarting() throws Exception {
        int port;
        try (var free = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            port = free.getLocalPort();
        }
        var database = Thread.ofVirtual().start(() -> startSlowly(port));
        try {
            assertThat(migrated(env("DB_HOST", "127.0.0.1", "DB_PORT", String.valueOf(port), "DB_SSLMODE", "disable")))
                    .extracting(line -> line.get("event")).startsWith("database_not_up_yet");
        } finally {
            database.interrupt();
        }
    }

    /** The job, Flyway's own connections and the API all refuse this environment, within the test's minute. */
    private void refused(Env env, String reason) {
        var failure = failure(env);
        assertThat(failure).hasEntrySatisfying("reason", text -> assertThat((String) text).contains(reason));
        assertThatThrownBy(() -> MigrationRunner.flyway(env, "phishdet-it").migrate()).cause()
                .isInstanceOfSatisfying(SQLException.class, error -> assertThat(error.getSQLState()).isEqualTo("08006"));
        try (var pool = new HikariDataSource(AppConfig.hikari(env))) {
            assertThatThrownBy(pool::getConnection).cause().isInstanceOfSatisfying(SQLException.class,
                    error -> assertThat(error.getSQLState()).isEqualTo("08006"));
        }
    }

    private Map<String, Object> failure(Env env) {
        try (var log = EventLog.capture()) {
            assertThatThrownBy(() -> new MigrationRunner(env).run(null)).isInstanceOf(IllegalStateException.class);
            assertThat(log.lines()).hasSize(1);
            assertThat(log.lines().toString()).doesNotContain(server.getHost(), OTHER_NAME, OWNER_PASSWORD);
            assertThat(log.lines().getFirst()).containsEntry("event", "schema_migration_failed");
            return log.lines().getFirst();
        }
    }

    /** A run of the job that succeeds; its log lines. */
    private static List<Map<String, Object>> migrated(Env env) {
        try (var log = EventLog.capture()) {
            new MigrationRunner(env).run(null);
            assertThat(log.lines()).extracting(line -> line.get("event")).endsWith("schema_migrated", "api_login_set");
            return log.lines();
        }
    }

    /** The job's and the API's settings, as in infra/service/tasks.tf, with these changes. */
    private Env env(String... changes) throws SQLException, IOException {
        var values = new HashMap<>(Map.of(
                "DB_HOST", server.getHost(), "DB_PORT", String.valueOf(server.getPort()), "DB_NAME", database,
                "DB_SSLMODE", "verify-full", "DB_SSLROOTCERT", certificate("ours"),
                "DB_MIGRATION_USER", OWNER, "DB_MIGRATION_PASSWORD", OWNER_PASSWORD,
                "DB_USER", "phishdet_app", "DB_PASSWORD", password));
        values.put("APP_DB_PASSWORD", password);
        for (int i = 0; i < changes.length; i += 2) {
            values.put(changes[i], changes[i + 1]);
        }
        return new Env(values);
    }

    /** The certificate of an authority that rds-like.sh has made ("ours" or "foreign"), as a file. */
    private String certificate(String authority) throws SQLException, IOException {
        var file = authority + ".pem";
        return Files.writeString(files.resolve(file), query("SELECT pg_read_file('" + file + "')")).toString();
    }

    private void superuser(String... statements) throws SQLException {
        try (var admin = connect(server.getPath().substring(1)); var statement = admin.createStatement()) {
            for (var sql : statements) {
                statement.execute(sql);
            }
        }
    }

    /** One value, asked by the superuser in this test's database. */
    private String query(String sql) throws SQLException {
        try (var admin = connect(database)) {
            return value(admin, sql);
        }
    }

    /** One value, asked by the API's login with this password for the organisation acme, over the API's kind of connection. */
    private String asApi(String sql, String password) throws SQLException, IOException {
        var options = new Properties();
        options.putAll(JdbcUrls.tls(env()));
        options.putAll(Map.of("user", "phishdet_app", "password", password));
        try (var api = DriverManager.getConnection(url(database), options)) {
            return value(api, "SELECT set_config('app.org', 'acme', false); " + sql);
        }
    }

    /** The first value of the last result. */
    private static String value(Connection connection, String sql) throws SQLException {
        try (var statement = connection.createStatement()) {
            statement.execute(sql);
            String value = null;
            do {
                try (var rows = statement.getResultSet()) {
                    value = rows != null && rows.next() ? rows.getString(1) : value;
                }
            } while (statement.getMoreResults() || statement.getUpdateCount() != -1);
            return value;
        }
    }

    private Connection connect(String database) throws SQLException {
        var login = server.getUserInfo().split(":", 2);
        return DriverManager.getConnection(url(database), login[0], login[1]);
    }

    private String url(String database) {
        return JdbcUrls.postgres(server.getHost(), String.valueOf(server.getPort()), database);
    }

    private void startSlowly(int port) {
        try {
            Thread.sleep(1_500);
            try (var listener = new ServerSocket(port, 5, InetAddress.getLoopbackAddress())) {
                try (var early = listener.accept()) {
                    early.getInputStream().read(new byte[1024]); // the driver's startup message
                    var fields = "SFATAL\0VFATAL\0C57P03\0Mthe database system is starting up\0\0"
                            .getBytes(StandardCharsets.US_ASCII);
                    var out = new DataOutputStream(early.getOutputStream());
                    out.writeByte('E');
                    out.writeInt(4 + fields.length);
                    out.write(fields);
                }
                while (true) {
                    var client = listener.accept();
                    var real = new Socket(server.getHost(), server.getPort());
                    Thread.ofVirtual().start(() -> copy(client, real));
                    Thread.ofVirtual().start(() -> copy(real, client));
                }
            }
        } catch (IOException | InterruptedException over) {
            // the test has ended
        }
    }

    private static void copy(Socket from, Socket to) {
        try (from; to) {
            from.getInputStream().transferTo(to.getOutputStream());
        } catch (IOException closed) {
            // the other direction has ended
        }
    }
}
