package phishdet.scan;

import java.io.Serial;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;

import phishdet.cache.Cache;
import phishdet.cache.Cache.CacheDecodeException;
import phishdet.cache.OneScanCache;
import phishdet.detector.DetectorClient;
import phishdet.detector.DetectorClient.HistoryFact;
import phishdet.detector.DetectorException;
import phishdet.history.ReputationHistory;
import phishdet.history.ScanStore;
import phishdet.history.ScanStore.ScanRow;
import phishdet.history.ScanStore.Signal;
import phishdet.log.EventLog;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * One scan, step by step as today's POST /api/scan does it (webapp/__init__.py:166-208). It has no HTTP types, so a
 * queue consumer can call it in a later phase.
 *
 * <p>The cache holds only what depends on the email itself; the history check and the score are computed on every
 * request, so a later flag on the sender always shows. The pipeline does today's DB and cache operations in the same
 * order, except that after the first cache failure in a scan the rest of that scan's cache calls are skipped
 * (OneScanCache; difference 16 in contract_tests/allowed_differences.md). With a cache that works, the verdicts are the
 * same with and without Valkey, as in the Flask app (tests/test_webapp.py,
 * test_same_scans_give_the_same_verdicts_through_valkey_and_through_the_database_only).
 */
public final class ScanService {

    public static final long STATIC_TTL_SECONDS = 3600;

    /** The response body (the detector's result plus "cached") and the fields of the request log line. */
    public record Outcome(ObjectNode body, String verdict, int score, boolean cached) {
    }

    /** A bug guard: the detector analysed other bytes than the API hashed. Public 500. */
    public static final class ShaMismatch extends RuntimeException {
        @Serial
        private static final long serialVersionUID = 1L;

        public ShaMismatch() {
            super("the detector's email_sha256 differs from the input's", null, false, false);
        }
    }

    private static final JsonMapper JSON = JsonMapper.shared();

    private final DetectorClient detector;
    private final ScanStore store;
    private final Cache cache;

    public ScanService(DetectorClient detector, ScanStore store, Cache cache) {
        this.detector = detector;
        this.store = store;
        this.cache = cache;
    }

    /**
     * Scans the raw bytes (already checked: not blank, within the size limits).
     *
     * @throws DetectorException.Unavailable public 503
     * @throws DetectorException.AnalysisFailed public 500
     * @throws ShaMismatch public 500
     */
    public Outcome scan(byte[] raw, String requestId) {
        var cache = new OneScanCache(this.cache); // a cache that is down costs one timeout per scan, not five
        var sha256 = sha256Hex(raw); // the same id the detector reports
        var rulesVersion = detector.tracker().current(requestId); // part of every cache key
        var staticPart = readStatic(cache, staticKey(rulesVersion, sha256), requestId);
        boolean cached = staticPart != null;
        for (int attempt = 0;; attempt++) {
            if (staticPart == null) {
                var analysis = detector.analyze(raw, requestId);
                rulesVersion = analysis.rulesVersion();
                staticPart = analysis.staticPart();
                if (!sha256.equals(staticPart.path("email_sha256").stringValue(null))) {
                    throw new ShaMismatch();
                }
            }
            var reputation = new ReputationHistory(store, cache, rulesVersion, error -> cacheFailed(error, requestId));
            var fact = historyFact(staticPart, reputation, requestId);
            ObjectNode result;
            try {
                result = detector.verdict(rulesVersion, staticPart, fact, requestId);
            } catch (DetectorException.RulesVersionMismatch mismatch) { // a rollout: analyse again, once
                if (attempt > 0 || mismatch.current() == null) {
                    throw new DetectorException.Unavailable("status", "rules_version_mismatch");
                }
                rulesVersion = mismatch.current();
                staticPart = null;
                cached = false;
                continue;
            } catch (DetectorException.BadStatic unreadable) { // a cached entry the detector can't read: a miss
                if (attempt > 0 || !cached) {
                    throw new DetectorException.Unavailable("status", "bad_static");
                }
                EventLog.warn("cache_decode_failed", "error", "BadStatic", "request_id", requestId);
                staticPart = null;
                cached = false;
                continue;
            }
            return finish(cache, result, staticPart, cached, rulesVersion, sha256, reputation, requestId);
        }
    }

    private Outcome finish(Cache cache, ObjectNode result, ObjectNode staticPart, boolean cached, String rulesVersion,
            String sha256, ReputationHistory reputation, String requestId) {
        if (!cached && !"unavailable".equals(result.path("history_status").stringValue(null))) {
            try { // nothing from an outage is kept; a hit never refreshes the TTL
                cache.set(staticKey(rulesVersion, sha256), JSON.writeValueAsString(staticPart), STATIC_TTL_SECONDS);
            } catch (RuntimeException error) {
                cacheFailed(error, requestId);
            }
        }
        var row = row(result);
        try {
            boolean trusted = store.insert(row);
            reputation.remember(row, trusted); // only after the commit, so a mark never runs ahead of the database
        } catch (RuntimeException error) { // the scan result still goes back to the user
            EventLog.warn("history_write_failed", "error", EventLog.errorName(error), "request_id", requestId);
        }
        result.put("cached", cached);
        return new Outcome(result, row.verdict(), row.score(), cached);
    }

    /** The history fact for the verdict: only an email with a sender domain is checked, as finish() does. */
    private HistoryFact historyFact(ObjectNode staticPart, ReputationHistory reputation, String requestId) {
        var domain = staticPart.path("sender_domain");
        if (!"email".equals(staticPart.path("input_type").stringValue(null)) || !domain.isString()
                || domain.stringValue().isEmpty()) {
            return HistoryFact.skipped();
        }
        try {
            return HistoryFact.ok(reputation.countTrustedFlags(domain.stringValue(),
                    staticPart.path("email_sha256").stringValue(null)));
        } catch (RuntimeException error) { // the verdict then reports the history unavailable and stays cautious
            EventLog.warn("history_read_failed", "error", EventLog.errorName(error), "request_id", requestId);
            return HistoryFact.unavailable();
        }
    }

    /**
     * A cached static part, or null on a miss. An unreadable entry is a miss with cache_decode_failed, as
     * StaticAnalysis.from_dict failing is today; a cache that fails is a miss with cache_failed.
     */
    private ObjectNode readStatic(Cache cache, String key, String requestId) {
        try {
            var value = cache.get(key);
            if (value == null || value.isEmpty()) {
                return null;
            }
            JsonNode entry = JSON.readTree(value);
            if (ReputationHistory.isFalsy(entry)) { // Python: "if data := cache.get(...)"
                return null;
            }
            if (entry instanceof ObjectNode staticPart && readable(staticPart)) {
                return staticPart;
            }
            throw new CacheDecodeException("not a static analysis");
        } catch (JacksonException notJson) {
            cacheFailed(new CacheDecodeException("not JSON"), requestId);
        } catch (RuntimeException error) {
            cacheFailed(error, requestId);
        }
        return null;
    }

    /** What StaticAnalysis.from_dict needs: the five keys, findings with id, reason and evidence, iterable notes. */
    static boolean readable(ObjectNode staticPart) {
        for (var key : new String[] {"input_type", "sender_domain", "email_sha256", "findings", "notes"}) {
            if (!staticPart.has(key)) {
                return false;
            }
        }
        if (!staticPart.get("findings").isArray() || !iterable(staticPart.get("notes"))) {
            return false;
        }
        for (JsonNode finding : staticPart.get("findings")) {
            if (!finding.isObject() || !finding.has("id") || !finding.has("reason") || !iterable(finding.get("evidence"))) {
                return false;
            }
        }
        return true;
    }

    private static boolean iterable(JsonNode node) {
        return node != null && (node.isArray() || node.isObject() || node.isString());
    }

    /** webapp/storage.py scan_row: all indicators, weight-0 ones too (auth.dmarc_pass has weight 0). */
    static ScanRow row(ObjectNode result) {
        var signals = new ArrayList<Signal>();
        for (JsonNode indicator : result.path("indicators")) {
            signals.add(new Signal(indicator.path("id").asString(), indicator.path("weight").asInt()));
        }
        return new ScanRow(result.path("email_sha256").asString(), result.path("sender_domain").stringValue(null),
                result.path("verdict").asString(), result.path("score").asInt(), signals);
    }

    private void cacheFailed(RuntimeException error, String requestId) { // the cache is an optimisation: go on without it
        if (error instanceof OneScanCache.Skipped) {
            return; // the failure that made this scan skip the cache is logged already
        }
        var event = error instanceof CacheDecodeException ? "cache_decode_failed" : "cache_failed";
        EventLog.warn(event, "error", EventLog.errorName(error), "request_id", requestId);
    }

    static String staticKey(String rulesVersion, String sha256) {
        return "static:" + rulesVersion + ":" + sha256;
    }

    public static String sha256Hex(byte[] raw) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
