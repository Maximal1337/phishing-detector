package phishdet.config;

import java.time.Duration;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;

import phishdet.account.Account;
import phishdet.account.Role;
import phishdet.cache.Cache;
import phishdet.cache.JedisCache;
import phishdet.cache.NoCache;
import phishdet.detector.DetectorClient;
import phishdet.history.PostgresScanStore;
import phishdet.history.ScanStore;
import phishdet.log.EventLog;
import phishdet.scan.ScanService;

/**
 * The API's collaborators, wired by hand from the environment: the detector client, the history store and its pool,
 * the cache. Nothing here is left to auto-configuration defaults; every setting says why.
 */
@Configuration
@Profile("!migrate & !first-admin")
public class AppConfig {

    @Bean
    DetectorClient detectorClient(Env env) {
        return new DetectorClient(env.get("DETECTOR_URL", "http://detector:8080"));
    }

    /** Only the scan store uses it. The API starts while the database is down: nothing waits for a connection at start. */
    @Bean(destroyMethod = "close")
    HikariDataSource pool(Env env) {
        return new HikariDataSource(hikari(env));
    }

    @Bean
    ScanStore scanStore(HikariDataSource pool) {
        return new PostgresScanStore(pool);
    }

    /**
     * Reads the history and asks the detector for its version while the API starts, as a made-up person and for nobody: on
     * half a CPU the first connection and the first calls of a JVM can take longer than the 3 s and 2 s that a request
     * waits for them. In the background, so that a database or a detector that is down neither stops nor delays the start.
     */
    @Bean
    public Thread warmUp(ScanStore store, DetectorClient detector) {
        return Thread.ofPlatform().daemon().name("warm-up").start(() -> {
            warmUp("history_warmed_up", () -> store.latest(new Account("", "warm-up", "warm-up", Role.EMPLOYEE), 1));
            warmUp("detector_warmed_up", () -> detector.version(null));
        });
    }

    /** Up to three times: the first attempt can be too slow itself, and what it has loaded stays loaded. */
    private static void warmUp(String event, Runnable call) {
        long start = System.nanoTime();
        String error = "none yet";
        for (int i = 0; i < 3 && error != null; i++) {
            try {
                call.run();
                error = null;
            } catch (RuntimeException failed) {
                error = EventLog.errorName(failed);
            }
        }
        EventLog.info(event, "duration_ms", Math.round((System.nanoTime() - start) / 1e5) / 10.0, "error", error);
    }

    public static HikariConfig hikari(Env env) {
        var config = new HikariConfig();
        config.setPoolName("phishdet-api"); // names the pool's threads and its own log lines
        // Loaded here, at start: an image without the driver fails at once, not at the first scan.
        config.setDriverClassName("org.postgresql.Driver");
        config.setJdbcUrl(JdbcUrls.postgres(env.get("DB_HOST", "db"), env.get("DB_PORT", "5432"), env.get("DB_NAME", "phishdet")));
        config.setUsername(env.get("DB_USER", ""));
        config.setPassword(env.get("DB_PASSWORD", ""));
        // At most 8 connections per instance for the 16 scans and history reads that work at once (web/ScanController); a
        // scan holds one only for its queries.
        config.setMaximumPoolSize(8);
        config.setMinimumIdle(0); // connections open when they are needed, the first one for warmUp
        // A scan waits at most 3 s for a connection (the default is 30 s), then reports the history unavailable.
        config.setConnectionTimeout(Duration.ofSeconds(3).toMillis());
        // Checking that a pooled connection is alive gives up after 1 s, well within the 3 s wait above.
        config.setValidationTimeout(Duration.ofSeconds(1).toMillis());
        config.setInitializationFailTimeout(-1); // start without the database
        // No statement runs longer than 3 s; the socket gives up after 5 s (a paused database), the connect after 3 s.
        // Every plan is made for the statement's own values: one plan for all organisations would read a big one's whole
        // history for the latest rows of a small one.
        config.setConnectionInitSql("SET statement_timeout = '3s'; SET plan_cache_mode = force_custom_plan");
        config.addDataSourceProperty("connectTimeout", "3");
        config.addDataSourceProperty("socketTimeout", "5");
        JdbcUrls.tls(env).forEach(config::addDataSourceProperty);
        config.addDataSourceProperty("ApplicationName", "phishdet-api"); // names the API in pg_stat_activity
        return config;
    }

    /** Valkey when CACHE_URL is set; otherwise no cache, and the same verdicts. */
    @Bean(destroyMethod = "close")
    Cache cache(Env env) {
        return env.isSet("CACHE_URL") ? new JedisCache(env.get("CACHE_URL", "")) : new NoCache();
    }

    @Bean
    ScanService scanService(DetectorClient detector, ScanStore store, Cache cache) {
        return new ScanService(detector, store, cache);
    }
}
