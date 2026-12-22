package phishdet.testing;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;

/**
 * A user pool's signing side for tests: RSA keys made at run time, access tokens like Cognito's, and the key set served
 * on loopback, which a test can take down, count and rotate.
 */
public final class TokenMint implements AutoCloseable {

    public static final String ISSUER = "https://cognito-idp.eu-north-1.amazonaws.com/eu-north-1_Test";
    public static final String CLIENT = "the-app-client";

    public final AtomicInteger fetches = new AtomicInteger();
    public volatile boolean down;
    public final RSAKey key = newKey("kid-1");
    private final List<RSAKey> served = new ArrayList<>(List.of(key));
    private final HttpServer server;

    public TokenMint() {
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        } catch (IOException failed) {
            throw new IllegalStateException(failed);
        }
        server.createContext("/keys", exchange -> {
            fetches.incrementAndGet();
            var body = keySet().getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(down ? 503 : 200, down ? -1 : body.length);
            if (!down) {
                exchange.getResponseBody().write(body);
            }
            exchange.close();
        });
        server.start();
    }

    public String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort() + "/keys";
    }

    @Override
    public void close() {
        server.stop(0);
    }

    public static RSAKey newKey(String kid) {
        try {
            return new RSAKeyGenerator(2048).keyID(kid).generate();
        } catch (JOSEException failed) {
            throw new IllegalStateException(failed);
        }
    }

    public synchronized void serve(RSAKey another) {
        served.add(another);
    }

    private synchronized String keySet() {
        return new JWKSet(List.copyOf(served)).toString(true); // the public halves only
    }

    /** A session id like Cognito's, new each time. */
    public static String newSid() {
        return "tkn" + UUID.randomUUID().toString().replace("-", "").substring(0, 25);
    }

    /** The claims of anna@acme's access token, an analyst's, issued now for 5 minutes. */
    public static JWTClaimsSet.Builder claims(Instant now) {
        return new JWTClaimsSet.Builder()
                .issuer(ISSUER).subject(UUID.randomUUID().toString())
                .claim("client_id", CLIENT).claim("token_use", "access").claim("username", "anna@acme")
                .claim("cognito:groups", List.of("acme:analyst")).claim("sid", newSid())
                .issueTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(300)));
    }

    public String sign(JWTClaimsSet claims) {
        return sign(claims, key);
    }

    public static String sign(JWTClaimsSet claims, RSAKey with) {
        try {
            var token = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(with.getKeyID()).build(), claims);
            token.sign(new RSASSASigner(with));
            return token.serialize();
        } catch (JOSEException failed) {
            throw new IllegalStateException(failed);
        }
    }
}
