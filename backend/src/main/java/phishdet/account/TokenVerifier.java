package phishdet.account;

import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

import com.nimbusds.jwt.JWTClaimsSet;

/**
 * Who a request comes from, by Cognito's access token alone: its signature (CognitoKeys), then every claim here. No
 * database and no call to Cognito, so a token stays good until it is stale; then it must be refreshed.
 */
public final class TokenVerifier {

    /**
     * Also the refresh token's life in the user pool. Counted here from the token's iat, so it is only the latest possible
     * end: a refreshed token is younger than its sign-in, which usually ends when Cognito refuses the next refresh.
     */
    static final Duration SIGN_IN_LIFE = Duration.ofHours(8);
    /** A session of a sign-in through our own form ("sso" ids belong to Cognito's pages, which are not used). */
    private static final Pattern SID = Pattern.compile("tkn[a-z0-9]{25}");

    private final CognitoKeys keys;
    private final String issuer;
    private final String clientId;
    private final Duration maxAge;
    private final Clock clock;

    public TokenVerifier(CognitoKeys keys, String issuer, String clientId, Duration maxAge, Clock clock) {
        this.keys = keys;
        this.issuer = issuer;
        this.clientId = clientId;
        this.maxAge = maxAge;
        this.clock = clock;
    }

    public sealed interface Checked {
    }

    /** A genuine token. {@code sid} is for the sign-out and the refresh only: never in a log line. */
    public record SignedIn(Account account, String sid, boolean fresh) implements Checked {
        @Override
        public String toString() {
            return "SignedIn[" + account + ", fresh=" + fresh + "]";
        }
    }

    public enum Refusal implements Checked {
        /** Forged, of another pool or client, or not fit for this app. */
        INVALID,
        /** Genuine, but not with exactly one role group of the person's own organisation. */
        NO_ROLE,
        /** Genuine, but the sign-in is over 8 hours old: nothing can refresh it. */
        ENDED,
        /** Genuine, but it names no session: the pool doesn't track them (Cognito.turnOnSessionTracking). */
        NO_SESSION
    }

    /**
     * Fetches the pool's keys and checks one signature with them. People come to a new instance with cookies that another one
     * gave them, all at once, and otherwise the first of them would fetch the keys while the rest wait for 2 s and get a 503.
     * The made-up token names no key: a name that isn't in the key set would cost the second of two fetches in 30 s.
     */
    public void warmUp() throws KeysUnavailable {
        var base64 = Base64.getUrlEncoder().withoutPadding();
        check(base64.encodeToString("{\"alg\":\"RS256\"}".getBytes(StandardCharsets.US_ASCII)) + "."
                + base64.encodeToString("{}".getBytes(StandardCharsets.US_ASCII)) + "." + base64.encodeToString(new byte[256]));
    }

    public Checked check(String token) throws KeysUnavailable {
        var claims = keys.verified(token);
        if (claims.isEmpty()) {
            return Refusal.INVALID;
        }
        try {
            return check(claims.get());
        } catch (ParseException wrongType) { // a claim that isn't of its type
            return Refusal.INVALID;
        }
    }

    private Checked check(JWTClaimsSet claims) throws ParseException {
        var sub = claims.getSubject();
        var username = claims.getStringClaim("username");
        var issued = claims.getIssueTime();
        var expires = claims.getExpirationTime();
        if (!issuer.equals(claims.getIssuer()) || !"access".equals(claims.getStringClaim("token_use"))
                || !clientId.equals(claims.getStringClaim("client_id"))
                || sub == null || username == null || issued == null || expires == null) {
            return Refusal.INVALID;
        }
        var person = Names.exact(username);
        if (person.isEmpty()) {
            return Refusal.INVALID;
        }
        var groups = claims.getStringListClaim("cognito:groups");
        if (groups != null && groups.contains(null)) {
            return Refusal.INVALID;
        }
        var role = role(groups, person.get().org());
        if (role.isEmpty()) {
            return Refusal.NO_ROLE;
        }
        var sid = claims.getStringClaim("sid");
        if (sid == null) {
            return Refusal.NO_SESSION;
        }
        if (!SID.matcher(sid).matches()) {
            return Refusal.INVALID;
        }
        var now = clock.instant();
        var age = Duration.between(issued.toInstant(), now);
        if (age.compareTo(SIGN_IN_LIFE) >= 0) {
            return Refusal.ENDED;
        }
        // No allowance for clocks that differ: a token taken for stale too early costs one refresh.
        boolean fresh = now.isBefore(expires.toInstant()) && age.compareTo(maxAge) < 0;
        return new SignedIn(new Account(sub, person.get().org(), person.get().login(), role.get()), sid, fresh);
    }

    /** The one role group among the token's groups, when it is of this organisation; other groups don't matter. */
    private static Optional<Role> role(List<String> groups, String org) {
        var roles = groups == null ? List.<Names.RoleGroup>of()
                : groups.stream().map(Names::roleGroup).flatMap(Optional::stream).toList();
        return roles.size() == 1 && roles.getFirst().org().equals(org)
                ? Optional.of(roles.getFirst().role()) : Optional.empty();
    }
}
