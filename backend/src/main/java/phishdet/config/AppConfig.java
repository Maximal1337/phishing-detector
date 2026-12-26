package phishdet.config;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.Callable;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;

import phishdet.account.Account;
import phishdet.account.Role;
import phishdet.account.TokenVerifier;
import phishdet.cache.Cache;
import phishdet.cache.JedisCache;
import phishdet.cache.NoCache;
import phishdet.detector.DetectorClient;
import phishdet.detector.DetectorClient.HistoryFact;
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

    private static final int POOL_SIZE = 8;
    private static final Duration WARM_UP_LIMIT = Duration.ofSeconds(20);

    @Bean
    DetectorClient detectorClient(Env env) {
        return new DetectorClient(env.get("DETECTOR_URL", "http://detector:8080"));
    }

    /** Only the scan store uses it. The API starts without the database too: only readyWhenWarm waits for it, for a while. */
    @Bean(destroyMethod = "close")
    HikariDataSource pool(Env env) {
        return new HikariDataSource(hikari(env));
    }

    @Bean
    ScanStore scanStore(HikariDataSource pool) {
        return new PostgresScanStore(pool);
    }

    /**
     * Reads the history as a made-up person, opens the pool's connections and has the detector judge a made-up mail while the
     * API starts: on half a CPU the first calls of a JVM can take longer than the 2 to 5 s that a request waits for them.
     * The mail is not a scan: it isn't saved, cached or logged as one. In the background, so that a database or a detector
     * that is down doesn't stop the start.
     */
    @Bean
    public Thread warmUp(ScanStore store, DetectorClient detector) {
        return Thread.ofPlatform().daemon().name("warm-up").start(() -> {
            boolean database = warmUp("history_warmed_up", 3,
                    () -> store.latest(new Account("", "warm-up", "warm-up", Role.EMPLOYEE), 1));
            if (database) {
                warmUp("connections_opened", 3, () -> { // those that a failed attempt opened stay in the pool
                    store.openConnections(POOL_SIZE);
                    return null;
                });
            }
            if (warmUp("detector_warmed_up", 3, () -> detector.tracker().current(null))) {
                warmUp("scan_warmed_up", 1, () -> {
                    var mail = "From: warm-up@example.com\r\n\r\nhello\r\n".getBytes(StandardCharsets.US_ASCII);
                    var analysis = detector.analyze(mail, null);
                    return detector.verdict(analysis.rulesVersion(), analysis.staticPart(), HistoryFact.ok(0), null);
                });
            }
        });
    }

    /**
     * Spring calls the instance ready (/readyz) when its runners are done. This one fetches Cognito's public keys, 2 s at
     * most, and waits for warmUp. The keys come only now, because CognitoConfig's warm-up, which ends before the port opens,
     * has to do the first TLS handshake: one within the 2 s would fail on half a CPU. One attempt only: two fetches in 30 s
     * are allowed, and the first people may need the second. In all not longer than the limit: scans work without the
     * database, and with the detector or Cognito down no other instance would do better.
     */
    @Bean
    ApplicationRunner readyWhenWarm(Thread warmUp, Env env, ObjectProvider<TokenVerifier> verifier) {
        return arguments -> {
            long start = System.nanoTime();
            var jvm = Runtime.getRuntime(); // what Java made of the container's limits
            EventLog.info("api_started", "processors", jvm.availableProcessors(), "max_heap_mb", jvm.maxMemory() >> 20);
            if (CognitoConfig.isConfigured(env)) {
                warmUp("keys_fetched", 1, () -> {
                    verifier.getObject().warmUp();
                    return null;
                });
            }
            waitFor(warmUp, WARM_UP_LIMIT.minusNanos(System.nanoTime() - start));
        };
    }

    static void waitFor(Thread warmUp, Duration limit) {
        try {
            if (!warmUp.join(limit)) {
                EventLog.warn("warm_up_unfinished");
            }
        } catch (InterruptedException stopped) { // thrown on, it would stop the API
            Thread.currentThread().interrupt();
        }
    }

    /** True when it worked. The first of several attempts can be too slow itself, and what it has loaded stays loaded. */
    private static boolean warmUp(String event, int attempts, Callable<?> step) {
        long start = System.nanoTime();
        String error = "none yet";
        for (int i = 0; i < attempts && error != null; i++) {
            try {
                step.call();
                error = null;
            } catch (Exception failed) {
                error = EventLog.errorName(failed);
            }
        }
        EventLog.info(event, "duration_ms", Math.round((System.nanoTime() - start) / 1e5) / 10.0, "error", error);
        return error == null;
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
        // scan holds one only for its queries. More don't fit: six instances, and for a while twelve during a rollout, hold
        // up to 96 of the database's 110. warmUp opens all 8, so that nobody in the first burst waits for a new one.
        config.setMaximumPoolSize(POOL_SIZE);
        config.setMinimumIdle(0); // start without the database; one that nobody used for ten minutes closes again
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
