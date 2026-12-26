package phishdet.account;

import java.io.IOException;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URL;
import java.text.ParseException;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSetBasedJWKSource;
import com.nimbusds.jose.jwk.source.JWKSetCacheRefreshEvaluator;
import com.nimbusds.jose.jwk.source.JWKSetRetrievalException;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.jwk.source.RateLimitReachedException;
import com.nimbusds.jose.jwk.source.URLBasedJWKSetSource;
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
 * token's header says about where to find a key is never read. They are fetched at start (TokenVerifier.warmUp), kept for
 * an hour, and in an outage for up to 10 hours (longer than a sign-in lasts), at most two fetches per window. When the
 * timer's fetch fails, the old keys count for one more hour, and only a token with an unknown key makes a request fetch.
 */
public final class CognitoKeys implements AutoCloseable {

    private static final int CONNECT_MS = 1_000;
    private static final int READ_MS = 1_000;
    private static final int MAX_BYTES = 51_200;
    /** The longest one fetch takes, however slowly the answer comes. */
    private static final Duration FETCH = Duration.ofSeconds(2);
    /** The longest a request waits while another one fetches the keys. */
    private static final long WAIT_MS = 2_000;

    private final DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
    private final KeySet keySet;
    private final JWKSetBasedJWKSource<SecurityContext> keys;

    public CognitoKeys(String url) {
        this(url, Duration.ofHours(1), Duration.ofSeconds(30), Duration.ofSeconds(30));
    }

    /** {@code refreshAhead} and the 2 s wait together must fit into {@code cacheLife}, or the build fails. */
    CognitoKeys(String url, Duration cacheLife, Duration refreshAhead, Duration window) {
        try {
            keySet = new KeySet(URI.create(url).toURL());
            keys = (JWKSetBasedJWKSource<SecurityContext>) JWKSourceBuilder.create(keySet)
                    .cache(cacheLife.toMillis(), WAIT_MS)
                    .refreshAheadCache(refreshAhead.toMillis(), true) // by a timer, so that nobody waits for it after a quiet hour
                    .rateLimited(window.toMillis())
                    .outageTolerant(true) // the last good keys, for ten cache lives
                    .build();
            processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, keys));
        } catch (MalformedURLException malformed) {
            throw new IllegalArgumentException("COGNITO_JWKS_URL is not a URL", malformed);
        }
        processor.setJWTClaimsSetVerifier((claims, context) -> { }); // TokenVerifier checks every claim
    }

    /** Stops the timer. Spring calls it when the API stops. */
    @Override
    public void close() throws IOException {
        keys.close();
    }

    /** The claims of a token that one of the pool's keys signed; empty for any other text. */
    Optional<JWTClaimsSet> verified(String token) throws KeysUnavailable {
        try {
            return Optional.of(processor.process(SignedJWT.parse(token), null));
        } catch (KeySourceException unreachable) { // before JOSEException, its parent: this is not the token's fault
            if (!keySet.down) { // else the fetch has said so
                EventLog.error("jwks_unavailable", "error", EventLog.errorName(unreachable));
            }
            throw new KeysUnavailable(unreachable instanceof RateLimitReachedException);
        } catch (BadJOSEException refused) {
            // This very class: none of the keys we have fits. While the key set is down those are the old ones, and the
            // token's key may be one that Cognito has just made.
            if (keySet.down && refused.getClass() == BadJOSEException.class) {
                throw new KeysUnavailable(false);
            }
            return Optional.empty();
        } catch (ParseException | JOSEException | NullPointerException refused) { // Nimbus throws the last for a header "null"
            return Optional.empty();
        }
    }

    /** Fetches the key set, in 2 s at most, and remembers whether that worked: the caches above it hide a failure. */
    private static final class KeySet extends URLBasedJWKSetSource<SecurityContext> {

        private volatile boolean down;

        KeySet(URL url) {
            super(url, new DefaultResourceRetriever(CONNECT_MS, READ_MS, MAX_BYTES));
        }

        @Override
        public JWKSet getJWKSet(JWKSetCacheRefreshEvaluator refresh, long time, SecurityContext context) throws KeySourceException {
            Throwable cause;
            try {
                var keys = Deadline.call(FETCH, () -> super.getJWKSet(refresh, time, context));
                down = false;
                return keys;
            } catch (ExecutionException failed) {
                cause = failed.getCause();
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
                cause = stopped;
            } catch (TimeoutException | RuntimeException noAnswer) {
                cause = noAnswer;
            }
            down = true;
            EventLog.error("jwks_unavailable", "error", EventLog.errorName(cause));
            throw new JWKSetRetrievalException("the key set could not be fetched", cause);
        }
    }
}
