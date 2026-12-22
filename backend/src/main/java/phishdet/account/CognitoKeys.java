package phishdet.account;

import java.net.MalformedURLException;
import java.net.URI;
import java.text.ParseException;
import java.time.Duration;
import java.util.Optional;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.jwk.source.RateLimitReachedException;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;

import phishdet.log.EventLog;

/**
 * Checks a token's RS256 signature with the user pool's public keys. The keys come from the one configured URL; what a
 * token's header says about where to find a key is never read. They are fetched when first needed, kept for an hour,
 * and in an outage for up to 10 hours (longer than a sign-in lasts), at most two fetches per window.
 */
public final class CognitoKeys {

    private static final int CONNECT_MS = 1_000;
    private static final int READ_MS = 1_000;
    private static final int MAX_BYTES = 51_200;
    /** The longest a request waits while another one fetches the keys. */
    private static final long WAIT_MS = 2_000;

    private final DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();

    public CognitoKeys(String url) {
        this(url, Duration.ofHours(1), Duration.ofSeconds(30), Duration.ofSeconds(30));
    }

    /** {@code refreshAhead} and the 2 s wait together must fit into {@code cacheLife}, or the build fails. */
    CognitoKeys(String url, Duration cacheLife, Duration refreshAhead, Duration window) {
        try {
            var keys = JWKSourceBuilder.create(URI.create(url).toURL(), new DefaultResourceRetriever(CONNECT_MS, READ_MS, MAX_BYTES))
                    .cache(cacheLife.toMillis(), WAIT_MS)
                    .refreshAheadCache(refreshAhead.toMillis(), false) // on a request shortly before the end, not on a timer
                    .rateLimited(window.toMillis())
                    .outageTolerant(true) // the last good keys, for ten cache lives
                    .build();
            processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, keys));
        } catch (MalformedURLException malformed) {
            throw new IllegalArgumentException("COGNITO_JWKS_URL is not a URL", malformed);
        }
        processor.setJWTClaimsSetVerifier((claims, context) -> { }); // TokenVerifier checks every claim
    }

    /** The claims of a token that one of the pool's keys signed; empty for any other text. */
    Optional<JWTClaimsSet> verified(String token) throws KeysUnavailable {
        try {
            return Optional.of(processor.process(SignedJWT.parse(token), null));
        } catch (KeySourceException unreachable) { // before JOSEException, its parent: this is not the token's fault
            EventLog.error("jwks_unavailable", "error", EventLog.errorName(unreachable));
            throw new KeysUnavailable(unreachable instanceof RateLimitReachedException);
        } catch (ParseException | BadJOSEException | JOSEException refused) {
            return Optional.empty();
        }
    }
}
