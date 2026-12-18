package phishdet.config;

import java.time.Duration;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;

import phishdet.cache.Cache;
import phishdet.cache.JedisCache;
import phishdet.cache.NoCache;
import phishdet.detector.DetectorClient;
import phishdet.history.MemoryScanStore;
import phishdet.history.PostgresScanStore;
import phishdet.history.ScanStore;
import phishdet.log.EventLog;
import phishdet.scan.ScanService;

/**
 * The API's collaborators, wired by hand from the environment: the detector client, the history store and its pool,
 * the cache. Nothing here is left to auto-configuration defaults; every setting says why.
 */
@Configuration
@Profile("!migrate")
public class AppConfig {

    @Bean
    DetectorClient detectorClient(Env env) {
        return new DetectorClient(env.get("DETECTOR_URL", "http://detector:8080"));
    }

    /**
     * PostgreSQL when DB_HOST is set, otherwise memory (lost on restart; logged history_in_memory). The pool is created
     * here, not by Spring Boot, so it exists only with a database, and it never connects at start: the API starts while
     * the database is down (difference 8).
     */
    @Bean(destroyMethod = "close")
    ScanStore scanStore(Env env, DetectorClient detector) {
        if (!env.isSet("DB_HOST")) {
            EventLog.warn("history_in_memory", "reason", "DB_HOST not set; history is lost on restart");
            return new MemoryScanStore(() -> detector.tracker().trustedSignals(null));
        }
        return new PostgresScanStore(new HikariDataSource(hikari(env)));
    }

    public static HikariConfig hikari(Env env) {
        var config = new HikariConfig();
        config.setPoolName("phishdet-api"); // names the pool's threads and its own log lines
        // Loaded here, at start: an image without the driver fails at once, not at the first scan.
        config.setDriverClassName("org.postgresql.Driver");
        config.setJdbcUrl(JdbcUrls.postgres(env.get("DB_HOST", ""), env.get("DB_PORT", "5432"), env.get("DB_NAME", "phishdet")));
        config.setUsername(env.get("DB_USER", ""));
        config.setPassword(env.get("DB_PASSWORD", ""));
        // 2 gunicorn workers x 4 connections today (webapp/gunicorn_conf.py, webapp/credentials.py); Tomcat has 16 threads.
        config.setMaximumPoolSize(8);
        config.setMinimumIdle(0); // no connection is opened before the first scan needs one
        // A scan waits at most 3 s for a connection (the default is 30 s), then reports the history unavailable.
        config.setConnectionTimeout(Duration.ofSeconds(3).toMillis());
        // Checking that a pooled connection is alive gives up after 1 s, well within the 3 s wait above.
        config.setValidationTimeout(Duration.ofSeconds(1).toMillis());
        config.setInitializationFailTimeout(-1); // start without the database
        // No statement runs longer than 3 s; the socket gives up after 5 s (a paused database), the connect after 3 s.
        config.setConnectionInitSql("SET statement_timeout = '3s'");
        config.addDataSourceProperty("connectTimeout", "3");
        config.addDataSourceProperty("socketTimeout", "5");
        config.addDataSourceProperty("sslmode", env.get("DB_SSLMODE", "prefer")); // libpq's default, as psycopg's today
        config.addDataSourceProperty("ApplicationName", "phishdet-api"); // names the API in pg_stat_activity
        return config;
    }

    /** Valkey when CACHE_URL is set; otherwise no cache, and the same verdicts (webapp/__init__.py:87-90). */
    @Bean(destroyMethod = "close")
    Cache cache(Env env) {
        return env.isSet("CACHE_URL") ? new JedisCache(env.get("CACHE_URL", "")) : new NoCache();
    }

    @Bean
    ScanService scanService(DetectorClient detector, ScanStore store, Cache cache) {
        return new ScanService(detector, store, cache);
    }
}
