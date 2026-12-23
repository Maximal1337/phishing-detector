package phishdet.account;

import java.io.IOException;
import java.util.Map;

import org.springframework.context.annotation.Lazy;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import phishdet.account.Cognito.NewPasswordRequired;
import phishdet.account.Cognito.Tokens;
import phishdet.account.IdpException.BadPassword;
import phishdet.account.IdpException.IdpBusy;
import phishdet.account.IdpException.IdpUnavailable;
import phishdet.account.IdpException.Refused;
import phishdet.account.IdpException.SessionGone;
import phishdet.account.TokenVerifier.Checked;
import phishdet.account.TokenVerifier.Refusal;
import phishdet.account.TokenVerifier.SignedIn;
import phishdet.web.ApiErrors;
import phishdet.web.JsonBody;
import phishdet.web.Requests;

/**
 * Signing in and out, who am I, and the own password. The password goes to Cognito and nowhere else; the browser gets
 * the encrypted cookies and never a token. Busy and unreachable answers of Cognito are ApiErrors' 503s, unless a method
 * says more. No answer in time doesn't mean that nothing happened: a change of a password then says what may hold.
 */
@RestController
@Profile("!migrate & !first-admin")
@Lazy // needs the sign-in settings; without them SecurityConfig answers every /api/ path first
public class SessionController {

    static final String REFUSED = "wrong name or password; after 5 wrong passwords an account is locked for up to 15 minutes";
    static final String NO_ROLE = "this account has no role; ask an admin of your organisation";
    static final String PASSWORD_REFUSED = "the sign-in service refused this password; choose another";
    static final String FIRST_PASSWORD_UNKNOWN = "your new password may already be set; sign in with it, or else with the"
            + " temporary one";
    static final String PASSWORD_UNKNOWN = "the password may have been changed; sign in with the new one, or else with the old"
            + " one";
    static final String SESSION_NOT_ENDED = "this browser is signed out, but the sign-in service could not end its session;"
            + " it ends by itself within 8 hours, or at once when you change your password";

    private final Cognito cognito;
    private final Sessions sessions;
    private final SessionCookies cookies;

    public SessionController(Cognito cognito, Sessions sessions, SessionCookies cookies) {
        this.cognito = cognito;
        this.sessions = sessions;
        this.cookies = cookies;
    }

    /**
     * Signs in. A person with a temporary password gets {@code new_password_required} and no cookie; the page then sends
     * the same name and password again, with {@code new_password}.
     */
    @PostMapping("/api/session")
    ResponseEntity<?> signIn(HttpServletRequest request, HttpServletResponse response) throws IOException, KeysUnavailable {
        var body = JsonBody.read(request);
        var name = body.text("name");
        var password = body.text("password");
        var newPassword = body.textIfGiven("new_password");
        if (!Passwords.possible(password)) {
            return ApiErrors.body(HttpStatus.BAD_REQUEST, "send a name and a password");
        }
        var problem = newPassword.flatMap(chosen -> Passwords.problem(chosen, password));
        if (problem.isPresent()) {
            return ApiErrors.body(HttpStatus.BAD_REQUEST, problem.get());
        }
        var person = Names.typed(name);
        if (person.isEmpty()) {
            return refused(request, "bad_name");
        }
        var username = person.get().toString();
        Tokens tokens;
        try (var calls = cognito.forSignIn(Requests.requestId(request))) {
            switch (calls.signIn(username, password)) {
                case Tokens given -> tokens = given;
                case NewPasswordRequired _ when newPassword.isEmpty() -> {
                    return ResponseEntity.ok(Map.of("new_password_required", true));
                }
                case NewPasswordRequired challenge -> {
                    try {
                        tokens = calls.chooseFirstPassword(username, challenge, newPassword.get());
                    } catch (IdpUnavailable unknown) {
                        return ApiErrors.body(HttpStatus.SERVICE_UNAVAILABLE, FIRST_PASSWORD_UNKNOWN);
                    }
                }
            }
        } catch (IdpBusy busy) { // not a 5xx: a stranger can cause it, and those raise the alarm that rolls a deployment back
            return ApiErrors.signInBusy(HttpStatus.TOO_MANY_REQUESTS);
        } catch (Refused refused) {
            return refused(request, refused.reason());
        } catch (BadPassword refused) {
            return ApiErrors.body(HttpStatus.BAD_REQUEST, PASSWORD_REFUSED);
        }
        Checked checked = sessions.checkNew(request, tokens.access());
        if (checked == Refusal.NO_ROLE) {
            Requests.logFields(request, Map.of("reason", "no_role"));
            return ApiErrors.body(HttpStatus.FORBIDDEN, NO_ROLE);
        }
        if (!(checked instanceof SignedIn signedIn)) { // the settings and the pool don't fit together
            throw SessionCookies.unusableToken(Requests.requestId(request));
        }
        cookies.set(request, response, tokens, signedIn.sid());
        var account = signedIn.account();
        Requests.signedIn(request, account.org(), account.sub());
        return ResponseEntity.ok(Map.of("user", account.json()));
    }

    /** One answer for a wrong password, an unknown name, a locked and a disabled account; only the log tells them apart. */
    private static ResponseEntity<?> refused(HttpServletRequest request, String reason) {
        Requests.logFields(request, Map.of("reason", reason));
        return ApiErrors.body(HttpStatus.UNAUTHORIZED, REFUSED);
    }

    @GetMapping("/api/session")
    ResponseEntity<?> whoAmI(@AuthenticationPrincipal Account person) {
        return ResponseEntity.ok(Map.of("user", person.json()));
    }

    /**
     * Signs this browser out: its cookies go first, whatever happens next, then Cognito ends the one session that the
     * access token names. The person's other browsers stay signed in.
     */
    @DeleteMapping("/api/session")
    ResponseEntity<?> signOut(HttpServletRequest request, HttpServletResponse response) {
        cookies.clear(response);
        var session = "none"; // no cookie of ours, or a sign-in that has ended: there is nothing to end
        try {
            if (sessions.current(request) instanceof SignedIn signedIn) { // a stale token will do: it is only read here
                var person = signedIn.account();
                Requests.signedIn(request, person.org(), person.sub());
                session = endSession(person, signedIn.sid(), Requests.requestId(request));
            }
        } catch (IdpException | KeysUnavailable failed) { // Cognito's failures have a line of their own, a full budget has none
            Requests.logFields(request, Map.of("session", "not_ended"));
            return ApiErrors.body(HttpStatus.SERVICE_UNAVAILABLE, SESSION_NOT_ENDED);
        }
        Requests.logFields(request, Map.of("session", session));
        return ResponseEntity.ok(Map.of("status", "signed out"));
    }

    private String endSession(Account person, String sid, String requestId) {
        try (var calls = cognito.forSignedIn(requestId)) {
            calls.revokeSession(person.username(), sid);
            return "ended";
        } catch (SessionGone gone) { // signed out elsewhere, by an admin, or by the person's 21st sign-in
            return "already_ended";
        }
    }

    /**
     * Changes the own password and signs the person out everywhere. The current password is checked with a sign-in,
     * whose tokens are dropped: a stolen cookie alone can't change it. It can guess until it is stale, and Cognito locks the
     * name after five wrong ones.
     */
    @PutMapping("/api/session/password")
    ResponseEntity<?> changePassword(@AuthenticationPrincipal Account person, HttpServletRequest request,
            HttpServletResponse response) throws IOException {
        var body = JsonBody.read(request);
        var current = body.text("current");
        var chosen = body.text("new");
        if (!Passwords.possible(current)) {
            return ApiErrors.body(HttpStatus.BAD_REQUEST, "send the current and the new password");
        }
        var problem = Passwords.problem(chosen, current);
        if (problem.isPresent()) {
            return ApiErrors.body(HttpStatus.BAD_REQUEST, problem.get());
        }
        var username = person.username();
        try (var calls = cognito.forSignedIn(Requests.requestId(request))) {
            try {
                calls.signIn(username, current);
            } catch (Refused refused) {
                if (refused.reason().equals("locked")) { // Cognito then refuses the right password too: no reason to sign out
                    return ApiErrors.body(HttpStatus.TOO_MANY_REQUESTS,
                            "too many wrong passwords for this name; try again in up to 15 minutes");
                }
                cookies.clear(response);
                trySignOutEverywhere(calls, username);
                return ApiErrors.body(HttpStatus.UNAUTHORIZED, "the current password is wrong, sign in again");
            }
            calls.signOutEverywhere(username); // before the change: if this fails, nothing has changed yet
            try {
                calls.setPassword(username, chosen, true);
            } catch (BadPassword refused) {
                return ApiErrors.body(HttpStatus.BAD_REQUEST, PASSWORD_REFUSED);
            } catch (IdpException unknown) {
                cookies.clear(response);
                trySignOutEverywhere(calls, username); // as after a change that worked
                return ApiErrors.body(HttpStatus.SERVICE_UNAVAILABLE, PASSWORD_UNKNOWN);
            }
            cookies.clear(response);
            try {
                calls.signOutEverywhere(username); // again: a sign-in with the old password may have come in between
            } catch (IdpException failed) {
                return ApiErrors.body(HttpStatus.SERVICE_UNAVAILABLE, "the password was changed; sign in again");
            }
        }
        return ResponseEntity.ok(Map.of("status", "password changed"));
    }

    /** Where the answer is the same whether it works or not; Cognito has logged why it didn't. */
    private static void trySignOutEverywhere(Cognito.Calls calls, String username) {
        try {
            calls.signOutEverywhere(username);
        } catch (IdpException notSignedOut) {
            // nothing more to do
        }
    }
}
