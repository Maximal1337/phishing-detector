package phishdet.account;

/**
 * What a call to Cognito came to when it wasn't a success (Cognito maps every SDK error to one of these). None carries
 * Cognito's message: it can hold the user name, and the local stand-in's even a token.
 */
public abstract sealed class IdpException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private IdpException() {
        super(null, null, false, false); // an answer, not a fault: no message, no stack trace
    }

    /** The name, password or refresh token was refused. */
    public static final class Refused extends IdpException {
        private static final long serialVersionUID = 1L;
        private final String reason;

        Refused(String reason) {
            this.reason = reason;
        }

        /** For the log only: refused, locked, disabled or temporary_password_expired. */
        public String reason() {
            return reason;
        }
    }

    /** The user name exists already. */
    public static final class Taken extends IdpException {
        private static final long serialVersionUID = 1L;
    }

    /** Cognito refused the new password. */
    public static final class BadPassword extends IdpException {
        private static final long serialVersionUID = 1L;
    }

    /** The session to end had already ended. */
    public static final class SessionGone extends IdpException {
        private static final long serialVersionUID = 1L;
    }

    /** The pool doesn't track sessions, so none can be ended: first-admin turns the tracking on. */
    public static final class TrackingOff extends IdpException {
        private static final long serialVersionUID = 1L;
    }

    /** The pool's tier has no session tracking (Lite). */
    public static final class PoolTier extends IdpException {
        private static final long serialVersionUID = 1L;
    }

    /** Too many calls at once: our own limits (Cognito) or Cognito's. */
    public static final class IdpBusy extends IdpException {
        private static final long serialVersionUID = 1L;
    }

    /** Anything else: no answer in time, a refusal by IAM, an answer nobody expects. */
    public static final class IdpUnavailable extends IdpException {
        private static final long serialVersionUID = 1L;
    }
}
