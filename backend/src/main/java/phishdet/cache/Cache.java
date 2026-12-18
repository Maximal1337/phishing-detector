package phishdet.cache;

/**
 * The result cache (webapp/storage.py ValkeyCache and NoCache). Values are JSON text; keys and values are UTF-8 on the
 * wire, so a Unicode sender domain gives the same key bytes redis-py writes. Two kinds of keys:
 * <pre>
 * static:&lt;rules version&gt;:&lt;sha256&gt;  the email's own analysis (no history, no score), 1 hour
 * flag:&lt;rules version&gt;:&lt;domain&gt;    a positive reputation mark: SHA-256s of emails that flagged the domain, 7 days
 * </pre>
 * There is no {@code @Cacheable}: annotations can't express "skip during an outage" or "an unreadable entry is a miss".
 */
public interface Cache extends AutoCloseable {

    /**
     * The value, or null when there is none.
     *
     * @throws CacheDecodeException when the stored bytes aren't UTF-8
     * @throws RuntimeException when the cache can't be reached (a miss for the caller, logged cache_failed)
     */
    String get(String key);

    void set(String key, String value, long ttlSeconds);

    @Override
    default void close() {
    }

    /** An entry this version can't read: the caller treats it as a miss and logs cache_decode_failed. */
    final class CacheDecodeException extends RuntimeException {
        @java.io.Serial
        private static final long serialVersionUID = 1L;

        public CacheDecodeException(String reason) {
            super(reason);
        }
    }
}
