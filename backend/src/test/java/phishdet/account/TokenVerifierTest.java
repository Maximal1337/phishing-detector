package phishdet.account;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;

import phishdet.account.TokenVerifier.Checked;
import phishdet.account.TokenVerifier.Refusal;
import phishdet.account.TokenVerifier.SignedIn;
import phishdet.log.EventLog;
import phishdet.testing.StuckServer;
import phishdet.testing.TokenMint;

/** Which access tokens count, whose they are and for how long; and what happens when the keys can't be fetched. */
@Timeout(60)
class TokenVerifierTest {

    /** Yesterday: only the injected clock may count, and by the real one every token here has long expired. */
    private static final Instant NOW = Instant.now().minus(Duration.ofDays(1)).truncatedTo(ChronoUnit.SECONDS);
    private static final Duration MAX_AGE = Duration.ofSeconds(300);
    private static final TokenMint MINT = new TokenMint();
    private static final TokenVerifier VERIFIER = verifier(NOW);

    @AfterAll
    static void stop() {
        MINT.close();
    }

    private static TokenVerifier verifier(Instant now) {
        return verifier(new CognitoKeys(MINT.url()), now, MAX_AGE);
    }

    private static TokenVerifier verifier(CognitoKeys keys, Instant now, Duration maxAge) {
        return new TokenVerifier(keys, TokenMint.ISSUER, TokenMint.CLIENT, maxAge, Clock.fixed(now, ZoneOffset.UTC));
    }

    private static JWTClaimsSet claims(Consumer<JWTClaimsSet.Builder> change) {
        var claims = TokenMint.claims(NOW);
        change.accept(claims);
        return claims.build();
    }

    @Test
    void aGenuineTokenSaysWhoItIs() throws Exception {
        var claims = claims(c -> c.claim("cognito:groups", List.of("beta-testers", "acme:admin")));
        assertThat(VERIFIER.check(MINT.sign(claims))).isEqualTo(new SignedIn(
                new Account(claims.getSubject(), "acme", "anna", Role.ADMIN), claims.getStringClaim("sid"), true));
        assertThat(VERIFIER.check(MINT.sign(claims)).toString()).as("the session id is never printed")
                .doesNotContain(claims.getStringClaim("sid"));
    }

    static Stream<Arguments> unfitClaims() {
        return Stream.of(
                Arguments.of("another issuer", change(c -> c.issuer(TokenMint.ISSUER + "x")), Refusal.INVALID),
                Arguments.of("no issuer", change(c -> c.issuer(null)), Refusal.INVALID),
                Arguments.of("another client", change(c -> c.claim("client_id", "another")), Refusal.INVALID),
                Arguments.of("an ID token", change(c -> c.claim("token_use", "id")), Refusal.INVALID),
                Arguments.of("no exp", change(c -> c.expirationTime(null)), Refusal.INVALID),
                Arguments.of("no iat", change(c -> c.issueTime(null)), Refusal.INVALID),
                Arguments.of("no sub", change(c -> c.subject(null)), Refusal.INVALID),
                Arguments.of("no username", change(c -> c.claim("username", null)), Refusal.INVALID),
                Arguments.of("a capital in the name", change(c -> c.claim("username", "Anna@acme")), Refusal.INVALID),
                Arguments.of("no organisation", change(c -> c.claim("username", "anna")), Refusal.INVALID),
                Arguments.of("two organisations", change(c -> c.claim("username", "anna@acme@x")), Refusal.INVALID),
                Arguments.of("a colon in the name", change(c -> c.claim("username", "anna@ac:me")), Refusal.INVALID),
                Arguments.of("groups that are no list", change(c -> c.claim("cognito:groups", "acme:admin")), Refusal.INVALID),
                Arguments.of("a null among the groups",
                        change(c -> c.claim("cognito:groups", Arrays.asList(null, "acme:admin"))), Refusal.INVALID),
                Arguments.of("no groups", change(c -> c.claim("cognito:groups", null)), Refusal.NO_ROLE),
                Arguments.of("an empty list of groups", change(c -> c.claim("cognito:groups", List.of())), Refusal.NO_ROLE),
                Arguments.of("two roles", change(c -> c.claim("cognito:groups", List.of("acme:admin", "acme:employee"))), Refusal.NO_ROLE),
                Arguments.of("a role elsewhere", change(c -> c.claim("cognito:groups", List.of("globex:admin"))), Refusal.NO_ROLE),
                Arguments.of("a role here and one elsewhere",
                        change(c -> c.claim("cognito:groups", List.of("acme:employee", "globex:admin"))), Refusal.NO_ROLE),
                Arguments.of("an unknown role", change(c -> c.claim("cognito:groups", List.of("acme:owner"))), Refusal.NO_ROLE),
                Arguments.of("no session", change(c -> c.claim("sid", null)), Refusal.NO_SESSION),
                Arguments.of("a session id of 27 characters",
                        change(c -> c.claim("sid", TokenMint.newSid().substring(0, 27))), Refusal.INVALID),
                Arguments.of("a session id in capitals", change(c -> c.claim("sid", "tknA" + TokenMint.newSid().substring(4))), Refusal.INVALID),
                Arguments.of("a session of Cognito's pages", change(c -> c.claim("sid", "sso" + TokenMint.newSid().substring(3))), Refusal.INVALID));
    }

    private static Consumer<JWTClaimsSet.Builder> change(Consumer<JWTClaimsSet.Builder> change) {
        return change;
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("unfitClaims")
    void aGenuineTokenThatDoesNotFitIsRefused(String what, Consumer<JWTClaimsSet.Builder> change, Refusal expected) throws Exception {
        assertThat(VERIFIER.check(MINT.sign(claims(change)))).as(what).isEqualTo(expected);
    }

    @Test
    void onlyThePoolsOwnSignatureCounts() throws Exception {
        var claims = claims(c -> { });
        assertThat(VERIFIER.check(new PlainJWT(claims).serialize())).as("alg none").isEqualTo(Refusal.INVALID);

        var mac = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID("kid-1").build(), claims);
        mac.sign(new MACSigner(MINT.key.toRSAPublicKey().getEncoded()));
        assertThat(VERIFIER.check(mac.serialize())).as("HS256 with the public key as the secret").isEqualTo(Refusal.INVALID);

        assertThat(VERIFIER.check(TokenMint.sign(claims, TokenMint.newKey("kid-1")))).as("another key under our kid")
                .isEqualTo(Refusal.INVALID);

        var parts = MINT.sign(claims).split("\\.");
        var changed = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8).replace("acme:analyst", "acme:admin");
        assertThat(VERIFIER.check(parts[0] + "." + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(changed.getBytes(StandardCharsets.UTF_8)) + "." + parts[2])).as("a changed payload").isEqualTo(Refusal.INVALID);

        for (var text : List.of("", "x", "a.b.c", "eyJ.eyJ.", "bnVsbA.x.y", MINT.sign(claims) + "x")) { // the fifth: "null"
            assertThat(VERIFIER.check(text)).as(text).isEqualTo(Refusal.INVALID);
        }
    }

    /** A header may name a key set of its own or carry a key; neither is looked at. */
    @Test
    void aKeyThatTheTokenBringsItselfIsNeverUsed() throws Exception {
        var forger = TokenMint.newKey("kid-1");
        try (var elsewhere = new TokenMint()) {
            var token = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).keyID("kid-1")
                    .jwk(forger.toPublicJWK()).jwkURL(java.net.URI.create(elsewhere.url())).build(), claims(c -> { }));
            token.sign(new RSASSASigner(forger));
            assertThat(VERIFIER.check(token.serialize())).isEqualTo(Refusal.INVALID);
            assertThat(elsewhere.fetches).hasValue(0);
        }
    }

    @Test
    void aTokenIsFreshThenStaleThenEnded() throws Exception {
        var keys = new CognitoKeys(MINT.url());
        // Cognito's 5 minutes on AWS, the stand-in's hour with our own limit of 30 s.
        var short5 = MINT.sign(claims(c -> { }));
        var hour = MINT.sign(claims(c -> c.expirationTime(Date.from(NOW.plusSeconds(3600)))));
        assertThat(fresh(verifier(keys, NOW.plusSeconds(299), Duration.ofHours(1)).check(short5))).as("exp - 1 s").isTrue();
        assertThat(fresh(verifier(keys, NOW.plusSeconds(300), Duration.ofHours(1)).check(short5))).as("exp").isFalse();
        assertThat(fresh(verifier(keys, NOW.plusSeconds(29), Duration.ofSeconds(30)).check(hour))).as("iat + max age - 1 s").isTrue();
        assertThat(fresh(verifier(keys, NOW.plusSeconds(30), Duration.ofSeconds(30)).check(hour))).as("iat + max age").isFalse();
        var eightHours = NOW.plus(Duration.ofHours(8));
        assertThat(fresh(verifier(keys, eightHours.minusSeconds(1), MAX_AGE).check(short5))).as("iat + 8 h - 1 s").isFalse();
        assertThat(verifier(keys, eightHours, MAX_AGE).check(short5)).as("iat + 8 h").isEqualTo(Refusal.ENDED);
        assertThat(verifier(keys, eightHours.plusSeconds(1), MAX_AGE).check(short5)).isEqualTo(Refusal.ENDED);
    }

    private static boolean fresh(Checked checked) {
        assertThat(checked).isInstanceOf(SignedIn.class);
        return ((SignedIn) checked).fresh();
    }

    // --- the key set ---

    /** Cache life 3 s, refreshed ahead by 1 s, two fetches in a window of 1 s: production has an hour, 30 s and 30 s. */
    private static CognitoKeys shortLived(TokenMint mint) {
        return new CognitoKeys(mint.url(), Duration.ofSeconds(3), Duration.ofSeconds(1), Duration.ofSeconds(1));
    }

    /** The first person after the start finds the keys there, and the second fetch of the window is still to be had. */
    @Test
    void theWarmUpFetchesTheKeysOnceAndSaysNothing() throws Exception {
        try (var mint = new TokenMint(); var log = EventLog.capture()) {
            var verifier = verifier(new CognitoKeys(mint.url()), NOW, MAX_AGE);
            verifier.warmUp();
            assertThat(mint.fetches).hasValue(1);
            assertThat(verifier.check(mint.sign(TokenMint.claims(NOW).build()))).isInstanceOf(SignedIn.class);
            assertThat(mint.fetches).hasValue(1);

            var newKey = TokenMint.newKey("kid-2");
            mint.serve(newKey);
            assertThat(verifier.check(TokenMint.sign(TokenMint.claims(NOW).build(), newKey))).isInstanceOf(SignedIn.class);
            assertThat(mint.fetches).hasValue(2);
            assertThat(log.lines()).isEmpty();
        }
    }

    @Test
    void theFirstFetchThatWorksRepairsAFailedWarmUp() throws Exception {
        try (var mint = new TokenMint()) {
            var verifier = verifier(new CognitoKeys(mint.url()), NOW, MAX_AGE);
            mint.down = true;
            assertThat(catchThrowableOfType(KeysUnavailable.class, verifier::warmUp)).isNotNull();
            mint.down = false;
            assertThat(verifier.check(mint.sign(TokenMint.claims(NOW).build()))).isInstanceOf(SignedIn.class);
        }
    }

    @Test
    void keysThatWereNeverLoadedRefuseNobody() {
        try (var mint = new TokenMint(); var log = EventLog.capture()) {
            var verifier = verifier(new CognitoKeys(mint.url()), NOW, MAX_AGE); // a window of 30 s: this takes less
            assertThat(mint.fetches).as("nothing is fetched before the warm-up").hasValue(0);
            var token = mint.sign(TokenMint.claims(NOW).build());
            mint.down = true;
            for (int i = 0; i < 3; i++) {
                var unavailable = catchThrowableOfType(KeysUnavailable.class, () -> verifier.check(token));
                assertThat(unavailable).as("request " + i).isNotNull();
                assertThat(unavailable.fetchesUsedUp()).as("request " + i).isEqualTo(i == 2);
            }
            assertThat(mint.fetches).hasValue(2);
            assertThat(log.events("jwks_unavailable")).as("one line for each fetch").hasSize(2).allSatisfy(e -> {
                assertThat(e).containsEntry("level", "ERROR").containsKey("error");
                assertThat(e.toString()).doesNotContain("127.0.0.1").doesNotContain("eyJ");
            });
        }
    }

    @Test
    void loadedKeysOutliveTheirCacheWhileTheKeySetIsDown() throws Exception {
        try (var mint = new TokenMint()) {
            var verifier = verifier(shortLived(mint), NOW, MAX_AGE);
            var token = mint.sign(TokenMint.claims(NOW).build());
            assertThat(verifier.check(token)).isInstanceOf(SignedIn.class);
            mint.down = true;
            Thread.sleep(4_000); // past the cache's 3 s
            for (int i = 0; i < 4; i++) { // the third one of a window can't even try to fetch
                assertThat(verifier.check(token)).isInstanceOf(SignedIn.class);
            }
            assertThat(mint.fetches).as("it did try").hasValueGreaterThan(1);
        }
    }

    /** The timer fetches them 1 s after the first time: the cache's 4 s less the 1 s ahead and the 2 s that a request waits. */
    @Test
    void theKeysAreFetchedAgainThoughNobodyAsks() throws Exception {
        try (var mint = new TokenMint(); var keys = new CognitoKeys(mint.url(), Duration.ofSeconds(4), Duration.ofSeconds(1),
                Duration.ofSeconds(1))) {
            verifier(keys, NOW, MAX_AGE).warmUp();
            Thread.sleep(3_900);
            assertThat(mint.fetches).hasValueGreaterThan(1);
        }
    }

    /** Cognito has a new key, and just then the key set can't be fetched: only the old keys are at hand. */
    @Test
    void aNewKeyIsNotTakenForAForgeryWhileTheKeySetIsDown() throws Exception {
        try (var mint = new TokenMint(); var log = EventLog.capture()) {
            var verifier = verifier(new CognitoKeys(mint.url(), Duration.ofHours(1), Duration.ofSeconds(30), Duration.ofSeconds(1)), NOW, MAX_AGE);
            var claims = TokenMint.claims(NOW).build();
            assertThat(verifier.check(mint.sign(claims))).isInstanceOf(SignedIn.class);
            var rotated = TokenMint.newKey("kid-2");
            mint.serve(rotated);
            mint.down = true;
            Thread.sleep(1_100); // a new window
            for (int i = 0; i < 3; i++) {
                assertThat(catchThrowableOfType(KeysUnavailable.class, () -> verifier.check(TokenMint.sign(claims, rotated))))
                        .as("request " + i).isNotNull();
            }
            assertThat(log.events("jwks_unavailable")).as("one line for each fetch").hasSize(mint.fetches.get() - 1);
            assertThat(verifier.check(mint.sign(claims))).as("the old key").isInstanceOf(SignedIn.class);
            assertThat(verifier.check(TokenMint.sign(claims, TokenMint.newKey("kid-1")))).as("another key under the old kid")
                    .isEqualTo(Refusal.INVALID);

            mint.down = false;
            Thread.sleep(1_100);
            assertThat(verifier.check(TokenMint.sign(claims, rotated))).isInstanceOf(SignedIn.class);
            assertThat(verifier.check(TokenMint.sign(claims, TokenMint.newKey("made-up")))).isEqualTo(Refusal.INVALID);
        }
    }

    /** One request fetches and the others wait for it, 2 s at most; the fetch itself ends after 2 s as well. */
    @ParameterizedTest
    @EnumSource(StuckServer.Behaviour.class)
    void aStuckKeySetHoldsNobodyForLong(StuckServer.Behaviour behaviour) throws Exception {
        try (var server = new StuckServer(behaviour); var log = EventLog.capture(); var requests = Executors.newFixedThreadPool(8)) {
            var verifier = verifier(new CognitoKeys(server.url()), NOW, MAX_AGE);
            var token = MINT.sign(claims(c -> { }));
            long start = System.nanoTime();
            var answers = new ArrayList<Future<KeysUnavailable>>();
            for (int i = 0; i < 8; i++) {
                answers.add(requests.submit(() -> catchThrowableOfType(KeysUnavailable.class, () -> verifier.check(token))));
            }
            for (var answer : answers) {
                assertThat(answer.get(30, TimeUnit.SECONDS)).isNotNull();
            }
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(7));
            assertThat(server.requests).hasValueBetween(1, 2);
            assertThat(log.events("jwks_unavailable")).isNotEmpty();
        }
    }

    @Test
    void anUnknownKidCostsAtMostTwoFetchesAWindowAndANewKeyIsFound() throws Exception {
        try (var mint = new TokenMint()) {
            var verifier = verifier(new CognitoKeys(mint.url(), Duration.ofHours(1), Duration.ofSeconds(30), Duration.ofSeconds(3)), NOW, MAX_AGE);
            var claims = TokenMint.claims(NOW).build();
            assertThat(verifier.check(mint.sign(claims))).isInstanceOf(SignedIn.class);
            var madeUp = List.of(TokenMint.newKey("made-up-1"), TokenMint.newKey("made-up-2"), TokenMint.newKey("made-up-3"));
            Thread.sleep(3_100); // a window without a fetch
            int before = mint.fetches.get();
            assertThat(verifier.check(TokenMint.sign(claims, madeUp.get(0)))).isEqualTo(Refusal.INVALID);
            assertThat(verifier.check(TokenMint.sign(claims, madeUp.get(1)))).isEqualTo(Refusal.INVALID);
            var third = catchThrowableOfType(KeysUnavailable.class, () -> verifier.check(TokenMint.sign(claims, madeUp.get(2))));
            assertThat(third).as("not refused: it could be a key Cognito has just made").isNotNull();
            assertThat(third.fetchesUsedUp()).isTrue();
            assertThat(mint.fetches.get() - before).isEqualTo(2);
            assertThat(verifier.check(mint.sign(claims))).as("a known key needs no fetch").isInstanceOf(SignedIn.class);

            Thread.sleep(3_100);
            var rotated = TokenMint.newKey("kid-2");
            mint.serve(rotated);
            before = mint.fetches.get();
            assertThat(verifier.check(TokenMint.sign(claims, rotated))).isInstanceOf(SignedIn.class);
            assertThat(mint.fetches.get() - before).isEqualTo(1);
        }
    }
}
