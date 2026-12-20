package phishdet.cache;

import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

import org.apache.commons.pool2.impl.GenericObjectPoolConfig;

import redis.clients.jedis.Connection;
import redis.clients.jedis.DefaultJedisClientConfig;
import redis.clients.jedis.RedisClient;
import redis.clients.jedis.SslOptions;
import redis.clients.jedis.SslVerifyMode;
import redis.clients.jedis.params.SetParams;
import redis.clients.jedis.util.JedisURIHelper;

/**
 * Valkey through Jedis, from CACHE_URL ({@code redis://} or {@code rediss://}, with an optional user, password and
 * database number). Connect and socket timeouts are 1 s each, as redis-py's today (webapp/storage.py ValkeyCache), and there
 * are no retries: a cache that doesn't answer costs a scan about a second per call, never more.
 */
public final class JedisCache implements Cache {

    private static final int TIMEOUT_MILLIS = 1000;
    private static final int POOL_SIZE = 16; // one per Tomcat thread (application.yml server.tomcat.threads.max)

    private final RedisClient client;

    public JedisCache(String url) {
        var uri = URI.create(url);
        if (!JedisURIHelper.isValid(uri)) {
            throw new IllegalArgumentException("CACHE_URL must be redis://host:port/db or rediss://host:port/db");
        }
        var builder = DefaultJedisClientConfig.builder()
                .connectionTimeoutMillis(TIMEOUT_MILLIS)
                .socketTimeoutMillis(TIMEOUT_MILLIS)
                .user(JedisURIHelper.getUser(uri))
                .password(JedisURIHelper.getPassword(uri))
                .database(JedisURIHelper.getDBIndex(uri));
        if (JedisURIHelper.isRedisSSLScheme(uri)) { // rediss://: TLS with the certificate and host name checked
            builder.sslOptions(SslOptions.builder().sslVerifyMode(SslVerifyMode.FULL).build());
        }
        var config = builder.build();
        var pool = new GenericObjectPoolConfig<Connection>();
        pool.setMaxTotal(POOL_SIZE);
        pool.setMaxIdle(POOL_SIZE); // idle connections are kept, so a busy minute doesn't reconnect
        pool.setMaxWait(Duration.ofMillis(TIMEOUT_MILLIS)); // a full pool waits as long as a slow cache, then gives up
        this.client = RedisClient.builder()
                .hostAndPort(JedisURIHelper.getHostAndPort(uri))
                .clientConfig(config)
                .poolConfig(pool)
                .build();
    }

    @Override
    public String get(String key) {
        byte[] value = client.get(key.getBytes(StandardCharsets.UTF_8));
        if (value == null) {
            return null;
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(value))
                    .toString();
        } catch (CharacterCodingException notUtf8) {
            throw new CacheDecodeException("not UTF-8");
        }
    }

    @Override
    public void set(String key, String value, long ttlSeconds) {
        client.set(key.getBytes(StandardCharsets.UTF_8), value.getBytes(StandardCharsets.UTF_8),
                SetParams.setParams().ex(ttlSeconds));
    }

    @Override
    public void close() {
        client.close();
    }
}
