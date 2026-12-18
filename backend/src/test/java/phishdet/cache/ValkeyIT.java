package phishdet.cache;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import phishdet.detector.DetectorClient;
import phishdet.history.MemoryScanStore;
import phishdet.history.ReputationHistory;
import phishdet.log.EventLog;
import phishdet.scan.ScanService;
import phishdet.testing.Emails;
import phishdet.testing.FakeDetector;
import redis.clients.jedis.RedisClient;

/** JedisCache against compose's Valkey (TEST_CACHE_URL): keys, values and TTLs as redis-py writes them, and the timeouts. */
@Tag("integration")
class ValkeyIT {

    private static final String URL = url();
    private RedisClient raw;
    private JedisCache cache;
    private final String prefix = "it-" + UUID.randomUUID().toString().substring(0, 8) + ":";

    private static String url() {
        var value = System.getenv("TEST_CACHE_URL");
        if (value == null || value.isEmpty()) {
            throw new IllegalStateException("TEST_CACHE_URL must be set for the integration tests (compose.test.yml java-tests)");
        }
        return value;
    }

    @BeforeEach
    void connect() {
        cache = new JedisCache(URL);
        var uri = URI.create(URL);
        raw = RedisClient.builder().hostAndPort(uri.getHost(), uri.getPort()).build();
    }

    @AfterEach
    void close() {
        cache.close();
        raw.close();
    }

    @Test
    void valuesAndUnicodeKeysAreUtf8OnTheWire() {
        var key = prefix + "flag:rv:bücher.example";
        cache.set(key, "[\"" + "a".repeat(64) + "\"]", 60);
        assertThat(raw.get(key.getBytes(StandardCharsets.UTF_8))).isEqualTo(("[\"" + "a".repeat(64) + "\"]").getBytes(StandardCharsets.UTF_8));
        assertThat(cache.get(key)).isEqualTo("[\"" + "a".repeat(64) + "\"]");
        assertThat(cache.get(prefix + "missing")).isNull();
    }

    @Test
    void entriesWrittenByRedisPyAreRead() {
        // json.dumps(...) as redis-py stores it: ASCII only (\\u escapes), ", " and ": " separators.
        var mark = "[\"" + "b".repeat(64) + "\", \"" + "c".repeat(64) + "\"]";
        raw.set(prefix + "flag:rv:bücher.example", mark); // the key's bytes as redis-py encodes a str: UTF-8
        var history = new ReputationHistory(new MemoryScanStore(List::of), new PrefixedCache(cache, prefix), "rv",
                e -> { throw e; });
        assertThat(history.countTrustedFlags("bücher.example", "a".repeat(64))).isEqualTo(2);
    }

    @Test
    void bytesThatAreNotUtf8AreADecodeFailure() {
        raw.set((prefix + "bad").getBytes(StandardCharsets.UTF_8), new byte[] {(byte) 0xff, (byte) 0xfe});
        assertThatThrownBy(() -> cache.get(prefix + "bad")).isInstanceOf(Cache.CacheDecodeException.class);
    }

    @Test
    void theScanWritesTheStaticEntryForAnHourAndTheMarkForAWeek() throws IOException {
        try (var detector = new FakeDetector(); var log = EventLog.capture()) {
            var store = new MemoryScanStore(() -> FakeDetector.TRUSTED);
            var service = new ScanService(new DetectorClient(detector.url()), store, new PrefixedCache(cache, prefix));
            var mail = Emails.shop("flag", 7);
            service.scan(mail, "rid");
            var staticKey = prefix + "static:aaaaaaaaaaaa:" + ScanService.sha256Hex(mail);
            var flagKey = prefix + "flag:aaaaaaaaaaaa:" + Emails.SHOP;
            assertThat(raw.ttl(staticKey)).isBetween(ScanService.STATIC_TTL_SECONDS - 5, ScanService.STATIC_TTL_SECONDS);
            assertThat(raw.ttl(flagKey)).isBetween(ReputationHistory.FLAG_TTL_SECONDS - 5, ReputationHistory.FLAG_TTL_SECONDS);
            raw.expire(staticKey, 100); // a hit that wrote the entry again would put the TTL back to an hour
            assertThat(service.scan(mail, "rid").cached()).isTrue();
            assertThat(raw.ttl(staticKey)).isBetween(1L, 100L); // a hit never refreshes the TTL
            assertThat(log.events("cache_failed")).isEmpty();
        }
    }

    @Test
    void aCacheThatDoesNotAnswerCostsAboutOneSecond() {
        // A port on the Valkey host where nothing listens: refused at once; an unroutable address: the 1 s connect timeout.
        var host = URI.create(URL).getHost();
        for (var url : List.of("redis://" + host + ":6390/0", "redis://10.255.255.1:6379/0")) {
            try (var down = new JedisCache(url)) {
                long started = System.nanoTime();
                assertThatThrownBy(() -> down.get("k")).isInstanceOf(RuntimeException.class);
                assertThat(Duration.ofNanos(System.nanoTime() - started)).as(url).isLessThan(Duration.ofMillis(2500));
            }
        }
    }

    /** The cache under a per-test prefix, so tests never share keys. */
    private record PrefixedCache(Cache cache, String prefix) implements Cache {
        @Override
        public String get(String key) {
            return cache.get(prefix + key);
        }

        @Override
        public void set(String key, String value, long ttlSeconds) {
            cache.set(prefix + key, value, ttlSeconds);
        }
    }
}
