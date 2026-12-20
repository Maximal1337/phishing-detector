package phishdet.history;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import phishdet.cache.Cache;
import phishdet.cache.OneScanCache;
import phishdet.history.ScanStore.ScanRow;
import phishdet.history.ScanStore.Signal;
import phishdet.testing.FakeDetector;
import phishdet.testing.Fakes.BrokenCache;
import phishdet.testing.Fakes.BrokenStore;
import phishdet.testing.Fakes.DictCache;

/** The truth table of ReputationHistory (webapp/storage.py) and the memory store's poisoning rule. */
class ReputationHistoryTest {

    private static final String DOMAIN = "shop.example.net";
    private static final String KEY = "flag:rv:" + DOMAIN;
    private final List<RuntimeException> cacheErrors = new ArrayList<>();

    private static String sha(char c) {
        return String.valueOf(c).repeat(64);
    }

    private static ScanRow row(char sha, String verdict, String... signals) {
        return new ScanRow(sha(sha), DOMAIN, verdict, 80, List.of(signals).stream().map(s -> new Signal(s, 0)).toList());
    }

    private static ScanRow scored(char sha, int score) {
        return new ScanRow(sha(sha), DOMAIN, "phishing", score, List.of(new Signal("sender.lookalike_domain", 35)));
    }

    private ReputationHistory history(ScanStore store, Cache cache) {
        return new ReputationHistory(store, cache, "rv", cacheErrors::add);
    }

    private static MemoryScanStore memory() {
        return new MemoryScanStore(() -> FakeDetector.TRUSTED);
    }

    // test_poisoning_rule_in_the_memory_store
    @Test
    void thePoisoningRuleInTheMemoryStore() {
        var store = memory();
        assertThat(store.insert(row('a', "phishing", "links.ip_host"))).isFalse(); // a forged From: doesn't count
        assertThat(store.insert(row('a', "phishing", "auth.dmarc_pass"))).isFalse(); // nor does a DMARC pass in the file
        assertThat(store.insert(row('a', "phishing", "sender.lookalike_domain", "history.domain_flagged"))).isFalse();
        assertThat(store.insert(scored('a', 49))).isFalse(); // raised to phishing while the history was down
        assertThat(store.trustedFlagShas(DOMAIN, sha('b'), 5)).isEmpty();
        assertThat(store.insert(scored('a', 50))).isTrue();
        assertThat(store.trustedFlagShas(DOMAIN, sha('b'), 5)).containsExactly(sha('a'));
        assertThat(store.trustedFlagShas(DOMAIN, sha('a'), 5)).isEmpty(); // the same email doesn't flag itself
        assertThat(store.insert(row('c', "suspicious", "sender.lookalike_domain"))).isTrue(); // trusted, but not phishing
        assertThat(store.trustedFlagShas(DOMAIN, sha('b'), 5)).containsExactly(sha('a'));
    }

    @Test
    void theMemoryStoreCapsAndOrdersLikeTheDatabase() {
        var store = memory();
        for (char c = 'a'; c <= 'g'; c++) {
            store.insert(row(c, "phishing", "sender.lookalike_domain"));
        }
        assertThat(store.trustedFlagShas(DOMAIN, sha('z'), ScanStore.FLAG_SHAS)).containsExactly(sha('g'), sha('f'), sha('e'),
                sha('d'), sha('c'));
        assertThat(store.latest(2)).extracting(ScanStore.StoredScan::id).containsExactly(7L, 6L);
    }

    @Test
    void aMarkWithOtherShasAnswersWithoutTheDatabase() {
        var cache = new DictCache();
        cache.items.put(KEY, "[\"" + sha('a') + "\", \"" + sha('b') + "\"]"); // as redis-py writes it
        assertThat(history(new BrokenStore(true, true), cache).countTrustedFlags(DOMAIN, sha('c'))).isEqualTo(2);
        assertThat(history(new BrokenStore(true, true), cache).countTrustedFlags(DOMAIN, sha('a'))).isEqualTo(1);
    }

    @Test
    void aMarkWithOnlyThisEmailAsksTheDatabase() {
        var cache = new DictCache();
        cache.items.put(KEY, "[\"" + sha('a') + "\"]");
        assertThatThrownBy(() -> history(new BrokenStore(true, true), cache).countTrustedFlags(DOMAIN, sha('a')))
                .isInstanceOf(IllegalStateException.class); // the database failure propagates: history unavailable
    }

    @Test
    void aMissThatFindsFlagsRestoresTheMarkAndAMissThatFindsNoneWritesNothing() {
        var store = memory();
        var cache = new DictCache();
        assertThat(history(store, cache).countTrustedFlags(DOMAIN, sha('z'))).isZero();
        assertThat(cache.items).isEmpty(); // "not flagged" is never cached
        store.insert(row('a', "phishing", "sender.lookalike_domain"));
        assertThat(history(store, cache).countTrustedFlags(DOMAIN, sha('z'))).isEqualTo(1);
        assertThat(cache.items.get(KEY)).isEqualTo("[\"" + sha('a') + "\"]");
    }

    @Test
    void rememberWritesOnlyTrustedPhishingNewestFirstCappedAtFive() {
        var cache = new DictCache();
        var history = history(memory(), cache);
        history.remember(row('a', "phishing", "links.ip_host"), false);
        history.remember(row('a', "suspicious", "sender.lookalike_domain"), true);
        history.remember(new ScanRow(sha('a'), null, "phishing", 90, List.of()), true);
        assertThat(cache.items).isEmpty();
        for (char c = 'a'; c <= 'f'; c++) {
            history.remember(row(c, "phishing", "sender.lookalike_domain"), true);
        }
        history.remember(row('b', "phishing", "sender.lookalike_domain"), true); // already there: moves to the front
        assertThat(cache.items.get(KEY)).isEqualTo("[\"" + sha('b') + "\",\"" + sha('f') + "\",\"" + sha('e') + "\",\""
                + sha('d') + "\",\"" + sha('c') + "\"]");
    }

    @Test
    void anUnreadableMarkIsAMissAndADecodeFailure() {
        for (var value : List.of("{\"not\": \"a list\"}", "[\"short\"]", "[1, 2]", "not json")) {
            var cache = new DictCache();
            cache.items.put(KEY, value);
            cacheErrors.clear();
            assertThat(history(memory(), cache).countTrustedFlags(DOMAIN, sha('z'))).as(value).isZero();
            assertThat(cacheErrors).as(value).singleElement().isInstanceOf(Cache.CacheDecodeException.class);
        }
    }

    @Test
    void aMarkOfMoreThanFiveShasIsCountedWholeAndRewrittenWithFive() { // webapp/storage.py counts a list of any length
        var cache = new DictCache();
        var seven = new StringBuilder("[");
        for (char c = 'a'; c <= 'g'; c++) {
            seven.append(c == 'a' ? "" : ", ").append('"').append(sha(c)).append('"');
        }
        cache.items.put(KEY, seven.append(']').toString());
        assertThat(history(new BrokenStore(true, true), cache).countTrustedFlags(DOMAIN, sha('z'))).isEqualTo(7);
        assertThat(history(new BrokenStore(true, true), cache).countTrustedFlags(DOMAIN, sha('a'))).isEqualTo(6);
        assertThat(cacheErrors).isEmpty();
        history(memory(), cache).remember(row('h', "phishing", "sender.lookalike_domain"), true); // writes still keep five
        assertThat(cache.items.get(KEY)).isEqualTo("[\"" + sha('h') + "\",\"" + sha('a') + "\",\"" + sha('b') + "\",\""
                + sha('c') + "\",\"" + sha('d') + "\"]");
    }

    @Test
    void falsyMarksAreEmptyWithoutAnError() {
        for (var value : List.of("", "[]", "{}", "null", "0", "false", "\"\"")) {
            var cache = new DictCache();
            cache.items.put(KEY, value);
            cacheErrors.clear();
            assertThat(history(memory(), cache).countTrustedFlags(DOMAIN, sha('z'))).isZero();
            assertThat(cacheErrors).as(value).isEmpty();
        }
    }

    @Test
    void aCacheThatFailsGoesToTheDatabase() {
        var store = memory();
        store.insert(row('a', "phishing", "sender.lookalike_domain"));
        assertThat(history(store, new BrokenCache()).countTrustedFlags(DOMAIN, sha('z'))).isEqualTo(1);
        // The read, then the restore: its own read of the mark and its write (as webapp/storage.py _add does).
        assertThat(cacheErrors).hasSize(3).allMatch(IllegalStateException.class::isInstance);
    }

    @Test
    void oneScanCallsADownCacheOnce() {
        var calls = new int[1];
        var counting = new BrokenCache();
        Cache cache = new Cache() {
            @Override
            public String get(String key) {
                calls[0]++;
                return counting.get(key);
            }

            @Override
            public void set(String key, String value, long ttlSeconds) {
                calls[0]++;
                counting.set(key, value, ttlSeconds);
            }
        };
        var store = memory();
        store.insert(row('a', "phishing", "sender.lookalike_domain"));
        var history = history(store, new OneScanCache(cache));
        assertThat(history.countTrustedFlags(DOMAIN, sha('z'))).isEqualTo(1);
        history.remember(row('b', "phishing", "sender.lookalike_domain"), true);
        assertThat(calls[0]).isEqualTo(1);
        assertThat(cacheErrors.stream().filter(e -> !(e instanceof OneScanCache.Skipped))).hasSize(1);
    }
}
