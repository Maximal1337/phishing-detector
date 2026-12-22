package phishdet.account;

import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import phishdet.account.IdpException.Refused;
import phishdet.account.IdpException.TrackingOff;
import phishdet.account.TokenVerifier.Checked;
import phishdet.account.TokenVerifier.Refusal;
import phishdet.account.TokenVerifier.SignedIn;
import phishdet.log.EventLog;
import phishdet.web.Requests;

/** Who a request's cookies belong to, and new tokens for them. */
public final class Sessions {

    private final TokenVerifier verifier;
    private final SessionCookies cookies;

    public Sessions(TokenVerifier verifier, SessionCookies cookies) {
        this.verifier = verifier;
        this.cookies = cookies;
    }

    /** What the access cookie says; INVALID also without one and for a value we didn't write. */
    Checked current(HttpServletRequest request) throws KeysUnavailable {
        var token = cookies.token(request, SessionCookies.ACCESS);
        return token.isPresent() ? verifier.check(token.get()) : Refusal.INVALID;
    }

    /**
     * Gets a new access token with the refresh cookie and sets its cookie: the person as they are now. Empty when the
     * sign-in has ended: no refresh cookie, Cognito refuses it, or the person has no role any more.
     */
    Optional<Account> refresh(HttpServletRequest request, HttpServletResponse response, SignedIn old, Cognito.Calls calls)
            throws KeysUnavailable {
        var refreshToken = cookies.token(request, SessionCookies.REFRESH);
        if (refreshToken.isEmpty()) {
            return Optional.empty();
        }
        Cognito.Tokens tokens;
        try {
            tokens = calls.refresh(refreshToken.get());
        } catch (Refused ended) {
            return Optional.empty();
        }
        var checked = checkNew(request, tokens.access());
        if (checked instanceof SignedIn renewed && samePerson(old, renewed)) {
            cookies.setAccess(request, response, tokens.access());
            return Optional.of(renewed.account());
        }
        return Optional.empty();
    }

    /** A token that Cognito has just given; {@link TrackingOff} when it names no session. */
    Checked checkNew(HttpServletRequest request, String accessToken) throws KeysUnavailable {
        var checked = verifier.check(accessToken);
        if (checked == Refusal.NO_SESSION) {
            EventLog.error("session_tracking_off", "operation", "AdminInitiateAuth", "request_id", Requests.requestId(request));
            throw new TrackingOff();
        }
        return checked;
    }

    /** The refresh cookie must be of the same sign-in as the access cookie. */
    private static boolean samePerson(SignedIn old, SignedIn renewed) {
        return old.sid().equals(renewed.sid()) && old.account().sub().equals(renewed.account().sub())
                && old.account().username().equals(renewed.account().username());
    }
}
