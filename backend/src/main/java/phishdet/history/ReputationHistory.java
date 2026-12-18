package phishdet.history;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.function.Consumer;

import phishdet.cache.Cache;
import phishdet.cache.Cache.CacheDecodeException;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The history check, read through positive domain marks in the cache; the database stays the source of truth. A port of
 * webapp/storage.py ReputationHistory (:233-286):
 * <ul>
 * <li>a mark is written only after the scan row is committed, and only for a flag that passes the poisoning rule;</li>
 * <li>only "flagged" is cached, never "not flagged"; after a miss that finds flags, the mark is restored;</li>
 * <li>with a mark, the database isn't asked, so the signal still works while the database is down; without one, a
 * database failure propagates and the scan reports the history as unavailable;</li>
 * <li>if the cache fails, everything goes to the database.</li>
 * </ul>
 * The count differs by path, as today: from the mark it counts SHA-256s, from the database it counts rows.
 */
public final class ReputationHistory {

    public static final long FLAG_TTL_SECONDS = 7L * 24 * 3600;

    private static final JsonMapper JSON = JsonMapper.shared();

    private final ScanStore store;
    private final Cache cache;
    private final String rulesVersion;
    private final Consumer<RuntimeException> onCacheError;

    /** {@code onCacheError} logs cache_decode_failed for an unreadable entry and cache_failed for anything else. */
    public ReputationHistory(ScanStore store, Cache cache, String rulesVersion, Consumer<RuntimeException> onCacheError) {
        this.store = store;
        this.cache = cache;
        this.rulesVersion = rulesVersion;
        this.onCacheError = onCacheError;
    }

    /**
     * Earlier trusted flags of this domain by other emails: from the mark, every other SHA-256 in it (both apps write
     * at most five, but a longer list is counted whole, as today); from the database, at most five rows.
     *
     * @throws RuntimeException when the mark has none and the database fails
     */
    public int countTrustedFlags(String senderDomain, String excludeSha256) {
        var others = mark(senderDomain).stream().filter(sha -> !sha.equals(excludeSha256)).count(); // never itself
        if (others > 0) {
            return (int) others;
        }
        var shas = store.trustedFlagShas(senderDomain, excludeSha256, ScanStore.FLAG_SHAS); // one query for both
        if (!shas.isEmpty()) {
            try {
                add(senderDomain, shas);
            } catch (RuntimeException cacheError) { // the answer is already known; the mark comes back next time
                onCacheError.accept(cacheError);
            }
        }
        return shas.size();
    }

    /** Call after the row is committed to the database, with the row's {@code trusted} value. */
    public void remember(ScanStore.ScanRow row, boolean trusted) {
        if (ScanStore.isTrustedFlag(row.verdict(), row.senderDomain(), trusted)) {
            try {
                add(row.senderDomain(), List.of(row.emailSha256()));
            } catch (RuntimeException cacheError) {
                onCacheError.accept(cacheError);
            }
        }
    }

    private String key(String senderDomain) {
        return "flag:" + rulesVersion + ":" + senderDomain;
    }

    /**
     * The SHA-256s in the mark; empty if there is none, the cache fails or the entry can't be read. A mark is a JSON
     * list of 64-character strings, of any length as webapp/storage.py reads it (both apps write at most FLAG_SHAS);
     * anything else is unreadable.
     */
    private List<String> mark(String senderDomain) {
        try {
            var value = cache.get(key(senderDomain));
            if (value == null || value.isEmpty()) {
                return List.of();
            }
            JsonNode mark = JSON.readTree(value);
            if (isFalsy(mark)) { // Python: cache.get(...) or []
                return List.of();
            }
            if (!mark.isArray()) {
                throw new CacheDecodeException("unexpected mark format");
            }
            var shas = new ArrayList<String>();
            for (JsonNode sha : mark) {
                if (!sha.isString() || sha.stringValue().codePointCount(0, sha.stringValue().length()) != 64) {
                    throw new CacheDecodeException("unexpected mark format");
                }
                shas.add(sha.stringValue());
            }
            return shas;
        } catch (JacksonException unreadable) {
            onCacheError.accept(new CacheDecodeException("not JSON"));
            return List.of();
        } catch (RuntimeException cacheError) {
            onCacheError.accept(cacheError);
            return List.of();
        }
    }

    /** Read-modify-write: two instances at once can drop a SHA from the mark, never add a wrong one. */
    private void add(String senderDomain, List<String> shas) {
        var merged = new LinkedHashSet<String>(shas);
        merged.addAll(mark(senderDomain));
        var kept = merged.stream().limit(ScanStore.FLAG_SHAS).toList();
        cache.set(key(senderDomain), JSON.writeValueAsString(kept), FLAG_TTL_SECONDS);
    }

    /** Python's truthiness of a parsed JSON value: null, false, 0, "", [] and {} are false. */
    public static boolean isFalsy(JsonNode node) {
        return node.isNull() || (node.isBoolean() && !node.booleanValue())
                || (node.isNumber() && node.asDouble() == 0.0)
                || (node.isString() && node.stringValue().isEmpty())
                || (node.isContainer() && node.isEmpty());
    }
}
