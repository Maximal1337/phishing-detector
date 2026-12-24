package phishdet.detector;

import java.util.function.UnaryOperator;

import phishdet.log.EventLog;

/**
 * The detector's rules_version, as the API last saw it. It is fetched when first needed, from
 * {@code /internal/v1/version}: by the warm-up at start (config/AppConfig), or by a request if the detector was down then,
 * so /healthz works without the detector. Every detector answer updates it, and a change is logged
 * {@code rules_version_changed}.
 */
public final class RulesVersionTracker {

    private final UnaryOperator<String> fetch;
    private volatile String rulesVersion;

    /** {@code fetch} asks the detector for its rules version, with the given request id. */
    public RulesVersionTracker(UnaryOperator<String> fetch) {
        this.fetch = fetch;
    }

    /** The current rules version, fetched first if it was never seen. */
    public String current(String requestId) {
        var known = rulesVersion;
        return known != null ? known : refresh(requestId);
    }

    /** The rules version seen if any, without asking the detector (the tests). */
    String known() {
        return rulesVersion;
    }

    private synchronized String refresh(String requestId) {
        if (rulesVersion == null) { // otherwise another scan fetched it while this one waited
            observe(fetch.apply(requestId));
        }
        return rulesVersion;
    }

    /** Called with the rules_version of every detector answer. */
    public synchronized void observe(String seen) {
        var old = rulesVersion;
        if (seen == null || seen.equals(old)) {
            return;
        }
        if (old != null) {
            EventLog.info("rules_version_changed", "old", old, "new", seen);
        }
        rulesVersion = seen;
    }
}
