package phishdet.detector;

import java.io.Serial;

/** What can go wrong in a call to the detector service, as the scan pipeline needs to tell it apart. */
public abstract sealed class DetectorException extends RuntimeException {

    @Serial
    private static final long serialVersionUID = 1L;

    DetectorException(String message) {
        super(message, null, false, false);
    }

    /**
     * Unreachable, reset (a gunicorn worker killed at its 10 s timeout), timed out, or an answer the API can't use:
     * public 503, logged detector_unavailable with {@code reason} (connect, timeout, reset or status) and {@code error}.
     */
    public static final class Unavailable extends DetectorException {
        @Serial
        private static final long serialVersionUID = 1L;
        private final String reason;
        private final String error;

        public Unavailable(String reason, String error) {
            super("detector unavailable: " + reason);
            this.reason = reason;
            this.error = error;
        }

        public String reason() {
            return reason;
        }

        public String error() {
            return error;
        }
    }

    /** The rules raised on this input (500 analysis_failed, e.g. the RecursionError of mail nested too deeply): public 500. */
    public static final class AnalysisFailed extends DetectorException {
        @Serial
        private static final long serialVersionUID = 1L;
        private final String errorClass;

        public AnalysisFailed(String errorClass) {
            super("analysis failed");
            this.errorClass = errorClass;
        }

        public String errorClass() {
            return errorClass;
        }
    }

    /** 409: the static part was made by another rules version (a rollout); the scan is redone once. */
    public static final class RulesVersionMismatch extends DetectorException {
        @Serial
        private static final long serialVersionUID = 1L;
        private final String current;

        public RulesVersionMismatch(String current) {
            super("rules version mismatch");
            this.current = current;
        }

        public String current() {
            return current;
        }
    }

    /** 422 bad_static: the detector can't read the static part; redone once when it came from the cache. */
    public static final class BadStatic extends DetectorException {
        @Serial
        private static final long serialVersionUID = 1L;

        public BadStatic() {
            super("bad static");
        }
    }
}
