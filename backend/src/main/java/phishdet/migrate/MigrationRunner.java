package phishdet.migrate;

import java.util.Map;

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
 * owner (DB_MIGRATION_USER / DB_MIGRATION_PASSWORD), runs the Flyway migrations, logs {@code schema_migrated} and
 * exits; the API itself never runs DDL, which removes today's lock race between instances starting at once.
 *
 * <ul>
 * <li>baselineOnMigrate with baseline 0: a database made by today's Python migrate() has no Flyway history, so it is
 * baselined below V1. V1 and V2 then change nothing (each is idempotent); V3 adds the API's role and its rights, and V4
 * gives the {@code trusted} column the current rule (on such a database the same one, so only a rewrite).</li>
 * <li>flyway.postgresql.transactional.lock=false: Flyway takes a session-level advisory lock by polling
 * pg_try_advisory_lock, the same fix as webapp/storage.py _take_migration_lock, so a waiting job holds no snapshot that
 * CREATE INDEX CONCURRENTLY in the running job would wait for.</li>
 * </ul>
 */
@Component
@Profile("migrate")
public class MigrationRunner implements ApplicationRunner {

    private final Env env;

    public MigrationRunner(Env env) {
        this.env = env;
    }

    @Override
    public void run(ApplicationArguments args) {
        long started = System.nanoTime();
        MigrateResult result;
        try {
            result = flyway(env, "phishdet-migrate").migrate();
        } catch (RuntimeException failed) {
            EventLog.error("schema_migration_failed", "error", EventLog.errorName(failed));
            throw failed;
        }
        var changes = result.migrations.stream().map(m -> "V" + m.version + " " + m.description).toList();
        EventLog.info("schema_migrated", "changes", changes, "seconds",
                Math.round((System.nanoTime() - started) / 10_000_000.0) / 100.0);
    }

    /** The Flyway setup of the migrate job, also used by the integration tests with their own Env. */
    public static Flyway flyway(Env env, String applicationName) {
        // Connect within 3 s; the job's name shows in pg_stat_activity; DB_SSLMODE as for the API.
        var url = JdbcUrls.postgres(env.get("DB_HOST", ""), env.get("DB_PORT", "5432"), env.get("DB_NAME", "phishdet"))
                + "?connectTimeout=3&ApplicationName=" + applicationName
                + "&sslmode=" + java.net.URLEncoder.encode(env.get("DB_SSLMODE", "prefer"), java.nio.charset.StandardCharsets.UTF_8);
        return Flyway.configure()
                .configuration(Map.of("flyway.postgresql.transactional.lock", "false")) // first: later settings win
                .dataSource(url, env.get("DB_MIGRATION_USER", ""), env.get("DB_MIGRATION_PASSWORD", ""))
                .locations("classpath:db/migration") // V1, V3 and V4
                .javaMigrations(new V2__TrustedFlagIndex()) // registered here, not scanned
                .baselineOnMigrate(true) // a database made by Python's migrate() has no Flyway history yet
                .baselineVersion("0") // below V1, so V1-V4 all run on such a database
                .connectRetries(10) // the database may still be starting (as webapp/storage.py create_schema retries)
                .lockRetryCount(120) // polls once a second: another migrate job may hold the lock for a while
                .cleanDisabled(true) // "flyway clean" drops everything: this job can never do it
                .failOnMissingLocations(true) // a jar without the SQL migrations fails instead of migrating nothing
                .loggers("slf4j") // Flyway's lines go through Logback, so SpringLogFormatter writes them as JSON
                .load();
    }
}
