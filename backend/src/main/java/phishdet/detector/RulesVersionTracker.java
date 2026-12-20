package phishdet.detector;

import java.util.List;
import java.util.function.Function;

import phishdet.log.EventLog;

/**
 * The detector's rules_version and trusted signal ids, as the API last saw them. They are fetched lazily from
 * {@code /internal/v1/version}, never at start-up, so /healthz works without the detector; every detector answer
 * updates the version, and a change is logged {@code rules_version_changed}.
 */
public final class RulesVersionTracker {

    /** What /internal/v1/version answers. */
    public record Version(String rulesVersion, List<String> trustedSignals) {
        public Version {
            trustedSignals = List.copyOf(trustedSignals);
        }
    }

    private final Function<String, Version> fetch;
    private volatile String rulesVersion;
    private volatile List<String> trustedSignals;

    /** {@code fetch} asks the detector for its version, with the given request id. */
    public RulesVersionTracker(Function<String, Version> fetch) {
        this.fetch = fetch;
    }

    /** The current rules version, fetched first if it was never seen. */
    public String current(String requestId) {
        var known = rulesVersion;
        return known != null ? known : refresh(requestId).rulesVersion();
    }

    /** A trusted flag (the poisoning rule) needs one of these ids, but that alone is not enough. From the detector. */
    public List<String> trustedSignals(String requestId) {
        var known = trustedSignals;
        return known != null ? known : refresh(requestId).trustedSignals();
    }

    /** The rules version seen if any, without asking the detector (the tests). */
    String known() {
        return rulesVersion;
    }

    private synchronized Version refresh(String requestId) {
        var knownVersion = rulesVersion;
        var knownSignals = trustedSignals;
        if (knownVersion != null && knownSignals != null) { // another scan fetched both while this one waited
            return new Version(knownVersion, knownSignals);
        }
        var version = fetch.apply(requestId);
        observe(version.rulesVersion());
        trustedSignals = version.trustedSignals();
        return version;
    }

    /** Called with the rules_version of every detector answer. */
    public synchronized void observe(String seen) {
        var old = rulesVersion;
        if (seen == null || seen.equals(old)) {
            return;
        }
        if (old != null) {
            EventLog.info("rules_version_changed", "old", old, "new", seen);
            trustedSignals = null; // asked again when next needed: another version may trust other signals
        }
        rulesVersion = seen;
    }
}
