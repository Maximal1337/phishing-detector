package phishdet.scan;

import java.io.Serial;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;

import phishdet.account.Account;
import phishdet.cache.Cache;
import phishdet.cache.Cache.CacheDecodeException;
import phishdet.cache.OneScanCache;
import phishdet.detector.DetectorClient;
import phishdet.detector.DetectorClient.HistoryFact;
import phishdet.detector.DetectorException;
import phishdet.history.ScanStore;
import phishdet.history.ScanStore.ScanRow;
import phishdet.history.ScanStore.Signal;
import phishdet.log.EventLog;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * One scan, step by step, as POST /api/scan does it, for the signed-in person. It has no HTTP types, so a queue
 * consumer can call it in a later phase.
 *
 * <p>The cache holds only what depends on the email itself; the history check and the score are computed on every
 * request, so a later flag on the sender always shows. Its keys name the organisation, so nobody can tell from
 * {@code cached} that another organisation got the same email. After the first cache failure in a scan the rest of
 * that scan's cache calls are skipped (OneScanCache). With a cache that works, the verdicts are the same with and
 * without Valkey (ScanServiceTest, and the differential run against contract_tests/oracle.py).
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
    public Outcome scan(Account person, byte[] raw, String requestId) {
        var cache = new OneScanCache(this.cache); // a cache that is down costs one timeout per scan, not two
        var sha256 = sha256Hex(raw); // the same id the detector reports
        var rulesVersion = detector.tracker().current(requestId); // part of every cache key
        var staticPart = readStatic(cache, staticKey(person.org(), rulesVersion, sha256), requestId);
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
            var fact = historyFact(person, staticPart, requestId);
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
            return finish(person, cache, result, staticPart, cached, rulesVersion, sha256, requestId);
        }
    }

    private Outcome finish(Account person, Cache cache, ObjectNode result, ObjectNode staticPart, boolean cached,
            String rulesVersion, String sha256, String requestId) {
        if (!cached && !"unavailable".equals(result.path("history_status").stringValue(null))) {
            try { // nothing from an outage is kept; a hit never refreshes the TTL
                cache.set(staticKey(person.org(), rulesVersion, sha256), JSON.writeValueAsString(staticPart), STATIC_TTL_SECONDS);
            } catch (RuntimeException error) {
                cacheFailed(error, requestId);
            }
        }
        var row = row(result);
        try {
            store.insert(person, row);
        } catch (RuntimeException error) { // the scan result still goes back to the user
            EventLog.warn("history_write_failed", "error", EventLog.errorName(error), "request_id", requestId);
        }
        result.put("cached", cached);
        return new Outcome(result, row.verdict(), row.score(), cached);
    }

    /** The history fact for the verdict: only an email with a sender domain is checked, as finish() does. */
    private HistoryFact historyFact(Account person, ObjectNode staticPart, String requestId) {
        var domain = staticPart.path("sender_domain");
        if (!"email".equals(staticPart.path("input_type").stringValue(null)) || !domain.isString()
                || domain.stringValue().isEmpty()) {
            return HistoryFact.skipped();
        }
        try {
            return HistoryFact.ok(store.trustedFlagShas(person, domain.stringValue(),
                    staticPart.path("email_sha256").stringValue(null), ScanStore.FLAG_SHAS).size());
        } catch (RuntimeException error) { // the verdict then reports the history unavailable and stays cautious
            EventLog.warn("history_read_failed", "error", EventLog.errorName(error), "request_id", requestId);
            return HistoryFact.unavailable();
        }
    }

    /**
     * A cached static part, or null on a miss. An unreadable entry is a miss with cache_decode_failed; a cache that
     * fails is a miss with cache_failed.
     */
    private ObjectNode readStatic(Cache cache, String key, String requestId) {
        try {
            var value = cache.get(key);
            if (value == null || value.isEmpty()) {
                return null;
            }
            JsonNode entry = JSON.readTree(value);
            if (isFalsy(entry)) { // Python: "if data := cache.get(...)"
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

    /** Python's truthiness of a parsed JSON value: null, false, 0, "", [] and {} are false. */
    static boolean isFalsy(JsonNode node) {
        return node.isNull() || (node.isBoolean() && !node.booleanValue())
                || (node.isNumber() && node.asDouble() == 0.0)
                || (node.isString() && node.stringValue().isEmpty())
                || (node.isContainer() && node.isEmpty());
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

    /** The stored row: all indicators, weight-0 ones too (auth.dmarc_pass has weight 0). */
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

    /** An organisation's name holds no ':', so keys of two organisations can't be the same. */
    static String staticKey(String org, String rulesVersion, String sha256) {
        return "static:" + org + ":" + rulesVersion + ":" + sha256;
    }

    public static String sha256Hex(byte[] raw) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
