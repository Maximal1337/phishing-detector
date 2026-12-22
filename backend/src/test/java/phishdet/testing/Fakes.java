package phishdet.testing;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import phishdet.account.Account;
import phishdet.cache.Cache;
import phishdet.history.ScanStore;

/** Fakes of the store and the cache, for the Java pipeline. */
public final class Fakes {

    private Fakes() {
    }

    /** DictCache: values kept as the JSON text that was set. */
    public static class DictCache implements Cache {
        public final Map<String, String> items = new ConcurrentHashMap<>();

        @Override
        public String get(String key) {
            return items.get(key);
        }

        @Override
        public void set(String key, String value, long ttlSeconds) {
            items.put(key, value);
        }

        public List<String> keys(String prefix) {
            return items.keySet().stream().filter(k -> k.startsWith(prefix)).sorted().toList();
        }
    }

    /** BrokenCache: every call fails as a cache that can't be reached. */
    public static final class BrokenCache implements Cache {
        @Override
        public String get(String key) {
            throw new IllegalStateException("cache down");
        }

        @Override
        public void set(String key, String value, long ttlSeconds) {
            throw new IllegalStateException("cache down");
        }
    }

    /** GarbageCache: every read finds bytes that aren't UTF-8, as JedisCache reports them. */
    public static final class GarbageCache extends DictCache {
        @Override
        public String get(String key) {
            throw new Cache.CacheDecodeException("not UTF-8");
        }
    }

    /** BrokenHistory: a memory store whose reads or writes fail with a message naming a host, which must not be logged. */
    public static final class BrokenStore implements ScanStore {
        public final MemoryScanStore delegate = new MemoryScanStore();
        public volatile boolean failRead;
        public volatile boolean failWrite;
        public int inserted;

        public BrokenStore(boolean failRead, boolean failWrite) {
            this.failRead = failRead;
            this.failWrite = failWrite;
        }

        @Override
        public List<String> trustedFlagShas(Account person, String senderDomain, String excludeSha256, int limit) {
            if (failRead) {
                throw new IllegalStateException("database at 10.0.0.5 refused");
            }
            return delegate.trustedFlagShas(person, senderDomain, excludeSha256, limit);
        }

        @Override
        public void insert(Account person, ScanRow row) {
            if (failWrite) {
                throw new IllegalStateException("database at 10.0.0.5 refused");
            }
            inserted++;
            delegate.insert(person, row);
        }

        @Override
        public List<StoredScan> latest(Account person, int limit) {
            if (failRead) {
                throw new IllegalStateException("database at 10.0.0.5 refused");
            }
            return delegate.latest(person, limit);
        }
    }
}
