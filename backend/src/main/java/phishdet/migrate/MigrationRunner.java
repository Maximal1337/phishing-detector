package phishdet.migrate;

import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Properties;

import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.output.MigrateResult;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import phishdet.config.Env;
import phishdet.config.JdbcUrls;
import phishdet.log.EventLog;
import phishdet.migrate.migrations.V2__TrustedFlagIndex;

/**
 * The one-shot schema job (profile {@code migrate}, the compose service {@code migrate}). It connects as the schema
 * owner (DB_MIGRATION_USER / DB_MIGRATION_PASSWORD), runs the Flyway migrations, logs {@code schema_migrated}, makes the
 * API's login (ApiLogin) and exits; the API itself never runs DDL, so instances that start at once never race for the
 * schema lock.
 *
 * <ul>
 * <li>baselineOnMigrate with baseline 0: a database made by the submitted Python app's migrate() has no Flyway history,
 * so it is baselined below V1. V1 and V2 then change nothing (each is idempotent); V3 adds the API's role and its
 * rights, V4 gives the {@code trusted} column the current rule (on such a database the same one, so only a rewrite),
 * and V5 adds the organisation and the author.</li>
 * <li>flyway.postgresql.transactional.lock=false: Flyway takes a session-level advisory lock by polling
 * pg_try_advisory_lock, so a waiting job holds no snapshot that
 * CREATE INDEX CONCURRENTLY in the running job would wait for.</li>
 * </ul>
 */
@Component
@Profile("migrate")
public class MigrationRunner implements ApplicationRunner {

    /** As long as the database isn't up: nothing answers yet, or it says that it is still starting (or stopping). */
    private static final List<String> NOT_UP_YET = List.of("08001", "57P03");

    private final Env env;

    public MigrationRunner(Env env) {
        this.env = env;
    }

    @Override
    public void run(ApplicationArguments args) {
        long started = System.nanoTime();
        MigrateResult result;
        try {
            awaitDatabase(env, Duration.ofMinutes(5));
            result = flyway(env, "phishdet-migrate").migrate();
        } catch (SQLException refused) {
            EventLog.error("schema_migration_failed", "reason", reason(refused), "sql_state", refused.getSQLState(),
                    "error", EventLog.errorName(rootCause(refused)));
            throw new IllegalStateException("the database refused the migrate job", refused);
        } catch (RuntimeException failed) {
            EventLog.error("schema_migration_failed", "error", EventLog.errorName(failed));
            throw failed;
        }
        var changes = result.migrations.stream().map(m -> "V" + m.version + " " + m.description).toList();
        EventLog.info("schema_migrated", "changes", changes, "seconds",
                Math.round((System.nanoTime() - started) / 10_000_000.0) / 100.0);
        try (var owner = DriverManager.getConnection(url(env), properties(env))) {
            ApiLogin.set(owner, env.get("APP_DB_PASSWORD", ""));
        } catch (SQLException refused) {
            EventLog.error("api_login_failed", "sql_state", refused.getSQLState(),
                    "error", EventLog.errorName(rootCause(refused)));
            throw new IllegalStateException("the API's login was not set", refused);
        }
        EventLog.info("api_login_set");
    }

    /**
     * Waits for a database that isn't up yet. Any other refusal ends the job at once: a certificate or a password that is
     * wrong now is wrong in a minute too.
     */
    static void awaitDatabase(Env env, Duration atMost) throws SQLException {
        long started = System.nanoTime();
        for (boolean first = true;; first = false) {
            try {
                DriverManager.getConnection(url(env), properties(env)).close();
                return;
            } catch (SQLException refused) {
                if (!NOT_UP_YET.contains(refused.getSQLState()) || System.nanoTime() - started > atMost.toNanos()) {
                    throw refused;
                }
                if (first) {
                    EventLog.warn("database_not_up_yet", "sql_state", refused.getSQLState(), "error",
                            EventLog.errorName(rootCause(refused)));
                }
            }
            try {
                Thread.sleep(1_000);
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(stopped);
            }
        }
    }

    /** In words, because the driver's own message names the host. */
    private static String reason(SQLException refused) {
        return switch (String.valueOf(refused.getSQLState())) {
            case "08001", "57P03" -> "the database didn't come up";
            case "08004" -> "the database offers no TLS, or DB_MIGRATION_PASSWORD is empty";
            case "08006" -> "TLS failed (the certificate, its authority in DB_SSLROOTCERT or its name) or the connection broke";
            case "28P01", "28000" -> "user or password refused";
            case "3D000" -> "no such database";
            default -> "see sql_state";
        };
    }

    private static Throwable rootCause(Throwable error) {
        var cause = error;
        while (cause.getCause() != null) {
            cause = cause.getCause();
        }
        return cause;
    }

    private static String url(Env env) {
        return JdbcUrls.postgres(env.get("DB_HOST", ""), env.get("DB_PORT", "5432"), env.get("DB_NAME", "phishdet"));
    }

    private static Properties properties(Env env) {
        var properties = new Properties();
        properties.putAll(options(env, "phishdet-migrate"));
        properties.put("user", env.get("DB_MIGRATION_USER", ""));
        properties.put("password", env.get("DB_MIGRATION_PASSWORD", ""));
        properties.put("loginTimeout", "10"); // the whole sign-in, also when something answers but never finishes
        return properties;
    }

    /** Connect within 3 s; the job's name shows in pg_stat_activity; TLS as for the API. */
    private static Map<String, String> options(Env env, String applicationName) {
        var options = JdbcUrls.tls(env);
        options.put("connectTimeout", "3");
        options.put("ApplicationName", applicationName);
        return options;
    }

    /** The Flyway setup of the migrate job, also used by the integration tests with their own Env. */
    public static Flyway flyway(Env env, String applicationName) {
        return Flyway.configure()
                .configuration(Map.of("flyway.postgresql.transactional.lock", "false")) // first: later settings win
                .dataSource(url(env), env.get("DB_MIGRATION_USER", ""), env.get("DB_MIGRATION_PASSWORD", ""))
                .jdbcProperties(options(env, applicationName))
                .locations("classpath:db/migration") // V1, V3, V4 and V5
                .javaMigrations(new V2__TrustedFlagIndex()) // registered here, not scanned
                .baselineOnMigrate(true) // a database made by Python's migrate() has no Flyway history yet
                .baselineVersion("0") // below V1, so V1-V5 all run on such a database
                .lockRetryCount(120) // polls once a second: another migrate job may hold the lock for a while
                .cleanDisabled(true) // "flyway clean" drops everything: this job can never do it
                .failOnMissingLocations(true) // a jar without the SQL migrations fails instead of migrating nothing
                .loggers("slf4j") // Flyway's lines go through Logback, so SpringLogFormatter writes them as JSON
                .load();
    }
}
