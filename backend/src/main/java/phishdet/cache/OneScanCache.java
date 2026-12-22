package phishdet.cache;

import java.io.Serial;

/**
 * The cache as one scan sees it: after the first call that fails because the cache can't be reached, the scan's other
 * calls are skipped at once instead of each waiting for its own timeout. A scan reads one entry and writes one, so a
 * cache that is down costs it one timeout, not two, and logs at most one cache_failed line. An unreadable entry
 * (CacheDecodeException) is not a failure of the cache and skips nothing.
 */
public final class OneScanCache implements Cache {

    /** Thrown instead of calling a cache that already failed in this scan; callers treat it as a miss, unlogged. */
    public static final class Skipped extends RuntimeException {
        @Serial
        private static final long serialVersionUID = 1L;

        Skipped() {
            super("the cache already failed in this scan", null, false, false);
        }
    }

    private final Cache cache;
    private boolean down;

    public OneScanCache(Cache cache) {
        this.cache = cache;
    }

    @Override
    public String get(String key) {
        if (down) {
            throw new Skipped();
        }
        try {
            return cache.get(key);
        } catch (CacheDecodeException unreadable) {
            throw unreadable;
        } catch (RuntimeException unreachable) {
            down = true;
            throw unreachable;
        }
    }

    @Override
    public void set(String key, String value, long ttlSeconds) {
        if (down) {
            throw new Skipped();
        }
        try {
            cache.set(key, value, ttlSeconds);
        } catch (RuntimeException unreachable) {
            down = true;
            throw unreachable;
        }
    }
}
