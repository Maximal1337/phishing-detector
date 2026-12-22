package phishdet.account;

/** Cognito's public keys can't be had right now, so no token can be checked: neither accepted nor refused. */
public final class KeysUnavailable extends Exception {

    private static final long serialVersionUID = 1L;

    private final boolean fetchesUsedUp;

    KeysUnavailable(boolean fetchesUsedUp) {
        super(null, null, false, false); // an answer, not a fault: no message, no stack trace
        this.fetchesUsedUp = fetchesUsedUp;
    }

    /** True when only our own limit on fetches stands in the way: worth another try after its window. */
    public boolean fetchesUsedUp() {
        return fetchesUsedUp;
    }
}
