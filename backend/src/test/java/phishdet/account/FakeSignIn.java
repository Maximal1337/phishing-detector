package phishdet.account;

import java.security.SecureRandom;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import phishdet.history.ScanStore;
import phishdet.testing.FakeCognito;
import phishdet.testing.MemoryScanStore;
import phishdet.testing.TokenMint;

/**
 * Sign-in for the HTTP tests: a fake Cognito that records its calls, tokens signed with a key made at run time, their
 * key set on loopback, and an in-memory history. Import it and add {@link #SETTINGS} to the test's Env.
 */
@TestConfiguration
public class FakeSignIn {

    public static final TokenMint MINT = new TokenMint();
    static final String KEY = randomKey();
    static final SessionCookies COOKIES = new SessionCookies(KEY);

    public static final Map<String, String> SETTINGS = Map.of("COGNITO_REGION", "eu-north-1", "COGNITO_USER_POOL_ID",
            "eu-north-1_Test", "COGNITO_CLIENT_ID", TokenMint.CLIENT, "COGNITO_ISSUER", TokenMint.ISSUER,
            "COGNITO_JWKS_URL", MINT.url(), "COGNITO_ENDPOINT", "http://127.0.0.1:9", "COOKIE_KEY", KEY);

    // The first fetch of the keys loads many classes: on half a CPU that can take longer than the 2 s it may, and the
    // first signed-in request of a test would be a 503. So it is done here once, again if it was too slow.
    static {
        boolean fetched = false;
        for (int i = 0; i < 10 && !fetched; i++) {
            try {
                fetched = new CognitoKeys(MINT.url()).verified(token(claims -> { })).isPresent();
            } catch (KeysUnavailable tooSlow) {
                // once more: what is loaded by now stays loaded
            }
        }
    }

    /** While false, a second passes between any two sign-ins, so the limit of 5 starts a second never shows. */
    static final AtomicBoolean TIME_STANDS_STILL = new AtomicBoolean();
    private static final AtomicLong NANOS = new AtomicLong();

    @Bean
    @Primary
    public FakeCognito fakeCognito() {
        return new FakeCognito();
    }

    @Bean
    @Primary
    Cognito cognitoWithItsOwnTime(FakeCognito fake) {
        // The limit is CognitoTest's: here a test may hold a call while it looks at the others.
        return new Cognito(fake, "eu-north-1_Test", TokenMint.CLIENT, Duration.ofSeconds(30),
                () -> TIME_STANDS_STILL.get() ? NANOS.get() : NANOS.addAndGet(1_000_000_000L));
    }

    @Bean
    @Primary
    public ScanStore memoryScanStore() {
        return new MemoryScanStore();
    }

    static String randomKey() {
        var bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    // --- tokens and cookies ---

    /** The claims of an access token of this age: issued so long ago, for 5 minutes. */
    static JWTClaimsSet.Builder claims(String username, Role role, Duration age) {
        var issued = Instant.now().minus(age);
        return TokenMint.claims(issued).claim("username", username)
                .claim("cognito:groups", List.of(Names.group(username.split("@")[1], role)))
                .expirationTime(Date.from(issued.plusSeconds(300)));
    }

    static String token(Consumer<JWTClaimsSet.Builder> change) {
        var claims = claims("anna@acme", Role.ANALYST, Duration.ZERO);
        change.accept(claims);
        return MINT.sign(claims.build());
    }

    /** The Cookie header of a browser that holds these tokens of one sign-in; a null one is left out. */
    static String cookie(String access, String refresh) {
        return (access == null ? "" : SessionCookies.ACCESS + "=" + COOKIES.encrypt(SessionCookies.ACCESS, access))
                + (access == null || refresh == null ? "" : "; ")
                + (refresh == null ? "" : refreshCookie(refresh, access == null ? "no session" : sid(access)));
    }

    static String refreshCookie(String refresh, String sid) {
        return SessionCookies.REFRESH + "=" + COOKIES.encrypt(SessionCookies.REFRESH + sid, refresh);
    }

    private static String sid(String access) {
        try {
            return SignedJWT.parse(access).getJWTClaimsSet().getStringClaim("sid");
        } catch (ParseException impossible) {
            throw new IllegalArgumentException(impossible);
        }
    }

    /** The Cookie header of a person who has just signed in. */
    public static String cookieOf(String username, Role role) {
        return cookie(MINT.sign(claims(username, role, Duration.ZERO).build()), "refresh-token");
    }
}
