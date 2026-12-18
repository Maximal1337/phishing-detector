package phishdet.cache;

import java.io.Serial;

/**
 * The cache as one scan sees it: after the first call that fails because the cache can't be reached, the scan's other
 * calls are skipped at once instead of each waiting for its own timeout. A scan makes up to five cache calls (the
 * static entry, the mark, the new entry, and the mark's read-modify-write); with Valkey paused and 1 s timeouts that
 * would be about 5 s, and a scan must finish in under 5 s while the cache is down. An unreadable entry
 * (CacheDecodeException) is not a failure of the cache and skips nothing.
 *
 * <p>Today's app tries every call (difference 16 in contract_tests/allowed_differences.md). So a scan logs at most one
 * cache_failed line, and after a transient error the scan doesn't read the reputation mark: if the database fails in
 * the same scan, the history is reported unavailable, where today's app could still flag the domain from the mark.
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
