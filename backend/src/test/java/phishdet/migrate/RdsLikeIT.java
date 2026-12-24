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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.zaxxer.hikari.HikariDataSource;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import phishdet.config.AppConfig;
import phishdet.config.Env;
import phishdet.log.EventLog;

/**
 * The migrate job and the API's pool against a PostgreSQL like the one on RDS (db-rds, made by src/test/rds-like.sh): TLS
 * with a certificate for the name db-rds, signed by an authority of its own.
 */
@Tag("integration")
@Timeout(60) // also the longest that a refusal may take
class RdsLikeIT {

    private static final String OWNER = "rds_owner";
    private static final String OWNER_PASSWORD = "ci-only-owner";
    private static final String OTHER_NAME = "db-another-name"; // the same server under a name its certificate lacks

    private final URI server = URI.create(System.getenv("TEST_RDS_URL"));
    private final String database = "rds_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);

    @TempDir
    Path files;

    @BeforeEach
    void aDatabaseOfItsOwn() throws SQLException {
        superuser("CREATE DATABASE " + database + " OWNER " + OWNER);
    }

    @AfterEach
    void dropped() throws SQLException {
        superuser("DROP DATABASE IF EXISTS " + database + " WITH (FORCE)");
    }

    @Test
    void theRightAuthorityAndNameConnectTheJobAndTheApi() throws Exception {
        var env = env();
        assertThat(migrate(env)).last().satisfies(line -> assertThat(line).containsEntry("event", "schema_migrated"));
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
        assertThat(migrate(env("DB_HOST", OTHER_NAME, "DB_SSLMODE", "verify-ca"))).last()
                .satisfies(line -> assertThat(line).containsEntry("event", "schema_migrated"));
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
            var lines = migrate(env("DB_HOST", "127.0.0.1", "DB_PORT", String.valueOf(port), "DB_SSLMODE", "disable"));
            assertThat(lines).extracting(line -> line.get("event")).startsWith("database_not_up_yet").endsWith("schema_migrated");
        } finally {
            database.interrupt();
        }
    }

    /** The job and the API both refuse this environment, within the test's minute; no line names the host. */
    private void refused(Env env, String reason) {
        var failure = failure(env);
        assertThat(failure).hasEntrySatisfying("reason", text -> assertThat((String) text).contains(reason));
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

    private static List<Map<String, Object>> migrate(Env env) {
        try (var log = EventLog.capture()) {
            new MigrationRunner(env).run(null);
            return log.lines();
        }
    }

    /** The job's and the API's settings, as in infra/service/tasks.tf, with these changes. */
    private Env env(String... changes) throws SQLException, IOException {
        var values = new HashMap<>(Map.of(
                "DB_HOST", server.getHost(), "DB_PORT", String.valueOf(server.getPort()), "DB_NAME", database,
                "DB_SSLMODE", "verify-full", "DB_SSLROOTCERT", certificate("ours"),
                "DB_MIGRATION_USER", OWNER, "DB_MIGRATION_PASSWORD", OWNER_PASSWORD,
                "DB_USER", OWNER, "DB_PASSWORD", OWNER_PASSWORD));
        for (int i = 0; i < changes.length; i += 2) {
            values.put(changes[i], changes[i + 1]);
        }
        return new Env(values);
    }

    /** The certificate of an authority that rds-like.sh has made ("ours" or "foreign"), as a file. */
    private String certificate(String authority) throws SQLException, IOException {
        try (var admin = superuser(); var statement = admin.createStatement();
                var rows = statement.executeQuery("SELECT pg_read_file('" + authority + ".pem')")) {
            rows.next();
            return Files.writeString(files.resolve(authority + ".pem"), rows.getString(1)).toString();
        }
    }

    private void superuser(String sql) throws SQLException {
        try (var admin = superuser(); var statement = admin.createStatement()) {
            statement.execute(sql);
        }
    }

    private Connection superuser() throws SQLException {
        var login = server.getUserInfo().split(":", 2);
        return DriverManager.getConnection("jdbc:postgresql://" + server.getHost() + ":" + server.getPort() + server.getPath(),
                login[0], login[1]);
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
