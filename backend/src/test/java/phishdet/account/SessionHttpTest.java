package phishdet.account;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Function;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;

import phishdet.config.Env;
import phishdet.log.EventLog;
import phishdet.testing.FakeCognito;
import phishdet.testing.FakeDetector;
import phishdet.testing.Http;
import phishdet.testing.Http.Response;
import phishdet.testing.RawHttp;
import phishdet.testing.RawHttp.Body;
import phishdet.testing.RawHttp.Framing;
import phishdet.testing.TokenMint;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.core.exception.ApiCallTimeoutException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.*;
import tools.jackson.databind.json.JsonMapper;

/**
 * Signing in and out, the cookies, the refresh and the own password over HTTP, with a fake Cognito that records every
 * call. ApiHttpTest has the rest of the API; the contract suite runs the same against the stand-in for Cognito.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(FakeSignIn.class)
@Timeout(120)
class SessionHttpTest {

    private static final FakeDetector DETECTOR = detector();
    private static final String PASSWORD = "the password of anna";
    private static final String OWN = "a password that anna chose";
    private static final String SET = "=[A-Za-z0-9_-]+; Path=/; Secure; HttpOnly; SameSite=Strict";
    private static final String CLEARED = "=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict";
    private static final String UNAVAILABLE = "the sign-in service is unavailable, try again in a minute";
    private static final String BUSY = "sign-in is busy, try again in a few seconds";

    private static FakeDetector detector() {
        try {
            return new FakeDetector();
        } catch (IOException failed) {
            throw new UncheckedIOException(failed);
        }
    }

    @TestConfiguration
    static class Config {
        @Bean
        @Primary
        Env testEnv() {
            var values = new HashMap<>(FakeSignIn.SETTINGS);
            values.put("DETECTOR_URL", DETECTOR.url());
            return new Env(values);
        }
    }

    @LocalServerPort
    int port;
    @Autowired
    FakeCognito cognito;
    private EventLog.Capture log;

    @BeforeEach
    void start() {
        cognito.reset();
        FakeSignIn.TIME_STANDS_STILL.set(false);
        log = EventLog.capture();
    }

    @AfterEach
    void stop() {
        log.close();
    }

    @AfterAll
    static void close() {
        DETECTOR.close();
    }

    // --- requests ---

    private Response send(String method, String path, String cookie, Object body) {
        var headers = new HashMap<String, String>();
        if (cookie != null) {
            headers.put("Cookie", cookie);
        }
        if (body != null) {
            headers.put("Content-Type", "application/json");
        }
        return new Http(port, "").send(method, path, body == null ? null : JsonMapper.shared().writeValueAsBytes(body), headers);
    }

    private Response signIn(String name, String password) {
        return send("POST", "/api/session", null, Map.of("name", name, "password", password));
    }

    private Response get(String path, String cookie) {
        return send("GET", path, cookie, null);
    }

    private Response signOut(String cookie) {
        return send("DELETE", "/api/session", cookie, null);
    }

    private Response changePassword(String cookie, String current, String chosen) {
        return send("PUT", "/api/session/password", cookie, Map.of("current", current, "new", chosen));
    }

    private static void assertError(Response response, int status, String message) {
        assertThat(response.status()).as(response.text()).isEqualTo(status);
        assertThat(response.json().toString()).isEqualTo(JsonMapper.shared().writeValueAsString(Map.of("error", message)));
    }

    private static void assertCleared(Response response) {
        assertThat(response.all("Set-Cookie")).containsExactly(SessionCookies.ACCESS + CLEARED, SessionCookies.REFRESH + CLEARED);
    }

    private static void assertCookiesKept(Response response) {
        assertThat(response.all("Set-Cookie")).isEmpty();
    }

    /** The fields of this answer's "request" line. */
    private Map<String, Object> line(Response response) {
        return log.events("request").stream().filter(e -> response.header("X-Request-Id").equals(e.get("request_id")))
                .findFirst().orElseThrow();
    }

    private static NewPasswordChallenge challenge() {
        return new NewPasswordChallenge("a-challenge-session");
    }

    private record NewPasswordChallenge(String session) {
        AdminInitiateAuthResponse answer() {
            return AdminInitiateAuthResponse.builder().challengeName(ChallengeNameType.NEW_PASSWORD_REQUIRED).session(session).build();
        }
    }

    private static String staleToken() {
        return FakeSignIn.MINT.sign(FakeSignIn.claims("anna@acme", Role.ANALYST, Duration.ofSeconds(301)).build());
    }

    // --- signing in ---

    @Test
    void aSignInSetsTwoEncryptedCookiesAndSaysWhoItIs() throws Exception {
        var claims = FakeSignIn.claims("anna@acme", Role.ANALYST, Duration.ZERO).build();
        var token = FakeSignIn.MINT.sign(claims);
        cognito.on("AdminInitiateAuth", FakeCognito.tokens(token, "the-refresh-token"));
        var response = signIn("  ANNA@acme ", PASSWORD); // as a phone types it
        assertThat(response.status()).isEqualTo(200);
        assertThat(response.json().toString()).isEqualTo("{\"user\":{\"id\":\"" + claims.getSubject()
                + "\",\"login\":\"anna\",\"organisation\":\"acme\",\"role\":\"analyst\"}}");
        var cookies = response.all("Set-Cookie");
        assertThat(cookies).hasSize(2);
        assertThat(cookies.get(0)).matches(SessionCookies.ACCESS + SET);
        assertThat(cookies.get(1)).matches(SessionCookies.REFRESH + SET);
        assertThat(cookies.toString()).doesNotContain(token).doesNotContain("the-refresh-token");
        // Nothing else shows a token: not the body, not another header, and the ID token nowhere at all.
        var others = new HashMap<>(response.headers());
        others.keySet().removeIf(name -> name.equalsIgnoreCase("Set-Cookie"));
        assertThat(response.text() + others).doesNotContain("eyJ").doesNotContain("the-id-token");
        assertThat(cookies.toString()).doesNotContain("the-id-token");

        var asked = cognito.requests(AdminInitiateAuthRequest.class).getFirst();
        assertThat(asked.authParameters()).containsEntry("USERNAME", "anna@acme").containsEntry("PASSWORD", PASSWORD);
        assertThat(line(response)).containsEntry("org", "acme").containsEntry("user_sub", claims.getSubject());
        assertThat(log.lines().toString()).doesNotContain("anna").doesNotContain(PASSWORD).doesNotContain(claims.getStringClaim("sid"));

        var cookie = Stream.of(cookies.get(0), cookies.get(1)).map(c -> c.substring(0, c.indexOf(';'))).toList();
        var me = get("/api/session", String.join("; ", cookie));
        assertThat(me.json()).isEqualTo(response.json());
        assertThat(cognito.operations()).as("who am I needs no call").containsExactly("AdminInitiateAuth");
    }

    @Test
    void aTemporaryPasswordGetsNoCookieUntilItIsReplacedInTheSameForm() {
        cognito.on("AdminInitiateAuth", challenge().answer());
        var asked = signIn("anna@acme", PASSWORD);
        assertThat(asked.status()).isEqualTo(200);
        assertThat(asked.text()).isEqualTo("{\"new_password_required\":true}");
        assertCookiesKept(asked);

        cognito.on("AdminRespondToAuthChallenge", AdminRespondToAuthChallengeResponse.builder()
                .authenticationResult(r -> r.accessToken(FakeSignIn.token(c -> { })).refreshToken("refresh")).build());
        var chosen = send("POST", "/api/session", null, Map.of("name", " Anna@ACME ", "password", PASSWORD, "new_password", OWN));
        assertThat(chosen.status()).isEqualTo(200);
        assertThat(chosen.all("Set-Cookie")).hasSize(2);
        var answer = cognito.requests(AdminRespondToAuthChallengeRequest.class).getFirst();
        assertThat(answer.session()).isEqualTo("a-challenge-session");
        assertThat(answer.challengeResponses()).isEqualTo(Map.of("USERNAME", "anna@acme", "NEW_PASSWORD", OWN));

        cognito.on("AdminRespondToAuthChallenge",
                FakeCognito.error(InvalidPasswordException.builder(), "eyJ anna@acme", InvalidPasswordException.class));
        assertError(send("POST", "/api/session", null, Map.of("name", "anna@acme", "password", PASSWORD, "new_password", OWN)),
                400, "the sign-in service refused this password; choose another");

        // No answer in time: Cognito may have taken it all the same, and then the temporary one is a wrong password.
        cognito.on("AdminRespondToAuthChallenge", ApiCallTimeoutException.create(2_000));
        var unknown = send("POST", "/api/session", null, Map.of("name", "anna@acme", "password", PASSWORD, "new_password", OWN));
        assertError(unknown, 503, "your new password may already be set; sign in with it, or else with the temporary one");
        assertCookiesKept(unknown);
    }

    /** 429, not 503: a stranger can cause it, and answers above 499 raise the alarm that rolls a deployment back. */
    @Test
    void aSignInThatCognitoThrottlesIs429() {
        var throttled = FakeCognito.error(TooManyRequestsException.builder(), "x", TooManyRequestsException.class);
        cognito.on("AdminInitiateAuth", throttled);
        assertTooBusy(signIn("anna@acme", PASSWORD));
        cognito.on("AdminInitiateAuth", challenge().answer());
        cognito.on("AdminRespondToAuthChallenge", throttled);
        assertTooBusy(send("POST", "/api/session", null, Map.of("name", "anna@acme", "password", PASSWORD, "new_password", OWN)));
    }

    private static void assertTooBusy(Response response) {
        assertError(response, 429, BUSY);
        assertThat(response.header("Retry-After")).isEqualTo("2");
        assertCookiesKept(response);
    }

    static Stream<Arguments> refusals() {
        return Stream.of(
                Arguments.of("Incorrect username or password. anna@acme eyJabc", "refused"),
                Arguments.of("User is disabled.", "disabled"),
                Arguments.of("Password attempts exceeded", "locked"),
                Arguments.of("Temporary password has expired and must be reset by an administrator.", "temporary_password_expired"));
    }

    @ParameterizedTest
    @MethodSource("refusals")
    void everyRefusalLooksTheSameAndOnlyTheLogSaysWhy(String message, String reason) {
        cognito.on("AdminInitiateAuth", FakeCognito.notAuthorized(message));
        assertRefused(signIn("anna@acme", PASSWORD), reason, message);
    }

    @Test
    void anUnknownNameLooksTheSameToo() {
        cognito.on("AdminInitiateAuth", FakeCognito.error(UserNotFoundException.builder(), "no anna@acme", UserNotFoundException.class));
        assertRefused(signIn("anna@acme", PASSWORD), "refused", "no anna@acme");
        cognito.on("AdminInitiateAuth",
                FakeCognito.error(PasswordResetRequiredException.builder(), "reset anna@acme", PasswordResetRequiredException.class));
        assertRefused(signIn("anna@acme", PASSWORD), "refused", "reset anna@acme");
        cognito.reset();
        for (var name : List.of("anna", "anna@acme@x", "an na@acme", "", "anna@ac:me", "@acme")) {
            assertRefused(signIn(name, PASSWORD), "bad_name", "anna");
        }
        assertThat(cognito.calls).as("a name that can't exist needs no call").isEmpty();
    }

    private void assertRefused(Response response, String reason, String neverLogged) {
        assertError(response, 401, "wrong name or password; after 5 wrong passwords an account is locked for up to 15 minutes");
        assertCookiesKept(response);
        assertThat(line(response)).containsEntry("reason", reason).doesNotContainKey("user_sub");
        assertThat(log.lines().toString()).doesNotContain(neverLogged).doesNotContain("eyJ");
    }

    @Test
    void passwordsThatCannotBeRightAre400WithoutACall() {
        for (var name : List.of("anna@acme", "nobody@acme")) {
            for (var password : List.of("", "x".repeat(257))) {
                assertError(signIn(name, password), 400, "send a name and a password");
            }
        }
        var rules = new HashMap<String, String>();
        rules.put("x".repeat(14), "the new password must be 15 to 64 characters");
        rules.put("x".repeat(65), "the new password must be 15 to 64 characters");
        rules.put(" " + OWN, "the new password must not start or end with a space");
        rules.put(PASSWORD, "the new password must differ from the old one");
        rules.forEach((chosen, text) -> assertError(send("POST", "/api/session", null,
                Map.of("name", "anna@acme", "password", PASSWORD, "new_password", chosen)), 400, text));
        assertThat(cognito.calls).isEmpty();
    }

    @Test
    void anAccountWithoutExactlyOneRoleOfItsOrganisationGets403() {
        for (var groups : List.of(List.<String>of(), List.of("acme:admin", "acme:employee"), List.of("globex:admin"))) {
            cognito.on("AdminInitiateAuth", FakeCognito.tokens(FakeSignIn.token(c -> c.claim("cognito:groups", groups)), "refresh"));
            var response = signIn("anna@acme", PASSWORD);
            assertError(response, 403, "this account has no role; ask an admin of your organisation");
            assertCookiesKept(response);
            assertThat(line(response)).containsEntry("reason", "no_role");
        }
    }

    @Test
    void whatCognitoShouldNeverSendIs503() {
        cognito.on("AdminInitiateAuth", FakeCognito.tokens(FakeSignIn.token(c -> c.claim("sid", null)), "refresh"));
        var untracked = signIn("anna@acme", PASSWORD);
        assertError(untracked, 503, UNAVAILABLE);
        assertThat(log.events("session_tracking_off")).hasSize(1);

        cognito.on("AdminInitiateAuth", AdminInitiateAuthResponse.builder().challengeName(ChallengeNameType.SMS_MFA).build());
        var challenged = signIn("anna@acme", PASSWORD);
        assertError(challenged, 503, UNAVAILABLE);
        assertThat(log.events("unexpected_challenge")).hasSize(1);

        cognito.on("AdminInitiateAuth", FakeCognito.tokens(FakeSignIn.token(c -> c.issuer("https://elsewhere.test/pool")), "refresh"));
        var foreign = signIn("anna@acme", PASSWORD);
        assertError(foreign, 503, UNAVAILABLE);
        assertThat(log.events("idp_unavailable")).singleElement().satisfies(e -> assertThat(e).containsEntry("reason", "token_unusable"));
        for (var response : List.of(untracked, challenged, foreign)) {
            assertCookiesKept(response);
        }
    }

    @Test
    void tokensTooLargeForABrowserAreNeverSet() {
        var small = accessTokenOf(1_000, 0);
        var large = accessTokenOf(2_400, 0);
        var odd = accessTokenOf(2_400, 2);
        var refused = List.of(signInWith(small, "r".repeat(2_973)), signInWith(accessTokenOf(4_100, 0), "r"),
                signInWith(odd, refreshTokenFor(odd, 6_001)));
        for (var response : refused) {
            assertError(response, 503, UNAVAILABLE);
            assertCookiesKept(response);
        }
        assertThat(log.events("idp_unavailable")).hasSize(3).allSatisfy(e -> assertThat(e).containsEntry("reason", "token_unusable"));

        assertThat(signInWith(small, "r".repeat(2_972)).status()).as("a cookie of 4,000 characters").isEqualTo(200);
        var largest = signInWith(large, refreshTokenFor(large, 6_000));
        assertThat(largest.status()).isEqualTo(200);
        var cookies = largest.all("Set-Cookie").stream().map(c -> c.substring(0, c.indexOf(';'))).toList();
        assertThat(cookies.stream().mapToInt(c -> c.length() - c.indexOf('=') - 1).sum()).isEqualTo(6_000);
        // Tomcat takes both at their largest next to 1,500 bytes of other headers.
        var answer = new Http(port, "").send("GET", "/api/session", null,
                Map.of("Cookie", String.join("; ", cookies), "X-Padding", "p".repeat(1_500)));
        assertThat(answer.status()).isEqualTo(200);

        // The same limits hold after a refresh, whose token may have grown.
        var old = FakeSignIn.claims("anna@acme", Role.ANALYST, Duration.ofSeconds(301)).build();
        var grown = FakeSignIn.claims("anna@acme", Role.ANALYST, Duration.ZERO).subject(old.getSubject()).claim("sid", old.getClaim("sid"))
                .claim("padding", "p".repeat(3_000)).build();
        cognito.on("AdminInitiateAuth", FakeCognito.tokens(FakeSignIn.MINT.sign(grown), null));
        var refreshed = get("/api/session", FakeSignIn.cookie(FakeSignIn.MINT.sign(old), "refresh"));
        assertError(refreshed, 503, UNAVAILABLE);
        assertCookiesKept(refreshed);
    }

    /** The characters of a cookie's value: 12 bytes of nonce, the token, 16 of tag, in base64url without padding. */
    private static int cookieLength(int tokenBytes) {
        return (4 * (tokenBytes + 28) + 2) / 3;
    }

    /** The refresh token whose cookie, together with the access token's, has exactly so many characters. */
    private static String refreshTokenFor(String access, int both) {
        int rest = both - cookieLength(access.length());
        var token = "r".repeat(rest * 3 / 4 - 28);
        assertThat(cookieLength(token.length())).isEqualTo(rest);
        return token;
    }

    /** A token with a cookie of at least so many characters and this remainder by 4: not every length exists in base64. */
    private static String accessTokenOf(int characters, int remainder) {
        for (int padding = 0;; padding++) {
            var claim = "p".repeat(padding);
            var token = FakeSignIn.token(c -> c.claim("padding", claim));
            int length = cookieLength(token.length());
            if (length >= characters && length % 4 == remainder) {
                return token;
            }
            padding += Math.max(0, (characters - length) / 2);
        }
    }

    private Response signInWith(String access, String refresh) {
        cognito.on("AdminInitiateAuth", FakeCognito.tokens(access, refresh));
        return signIn("anna@acme", PASSWORD);
    }

    // --- the body and other sites ---

    @Test
    void onlyASmallJsonBodyIsRead() {
        var http = new Http(port, "");
        var json = "{\"name\":\"anna@acme\",\"password\":\"p\"}";
        for (var type : List.of("application/x-www-form-urlencoded", "text/plain", "multipart/form-data; boundary=x", "")) {
            assertError(http.send("POST", "/api/session", json.getBytes(StandardCharsets.UTF_8),
                    type.isEmpty() ? Map.of() : Map.of("Content-Type", type)), 415, "send JSON");
        }
        var typed = Map.of("Content-Type", "application/json; charset=utf-8");
        for (var wrong : List.of("", "{", "null", "[]", "\"text\"", "{\"name\":\"anna@acme\"}", "{\"name\":1,\"password\":\"p\"}",
                "{\"name\":\"anna@acme\",\"password\":null}", "{\"name\":\"anna@acme\",\"password\":\"p\",\"new_password\":[]}")) {
            assertError(http.send("POST", "/api/session", wrong.getBytes(StandardCharsets.UTF_8), typed), 400, "bad request");
        }
        assertThat(cognito.calls).isEmpty();
        cognito.on("AdminInitiateAuth", FakeCognito.tokens(FakeSignIn.token(c -> { }), "refresh"));
        var padded = json.substring(0, json.length() - 1) + ",\"org\":\"globex\",\"x\":\"";
        var largest = padded + "x".repeat(4_096 - padded.length() - 2) + "\"}";
        assertThat(http.send("POST", "/api/session", largest.getBytes(StandardCharsets.UTF_8), typed).status()).isEqualTo(200);
        assertError(http.send("POST", "/api/session", (largest + " ").getBytes(StandardCharsets.UTF_8), typed), 413, "the request is too large");
        var chunked = new RawHttp(port).send("POST", "/api/session", typed, Body.of((largest + " ").getBytes(StandardCharsets.UTF_8)),
                Framing.CHUNKED);
        assertThat(chunked.status()).as("without a length").isEqualTo(413);

        // Refused after the first 4,097 bytes: a stranger can't make the API hold what the Content-Length promises.
        var raw = new RawHttp(port);
        var promised = "POST /api/session HTTP/1.1\r\n" + raw.host() + "\r\nContent-Type: application/json\r\n"
                + "Content-Length: 100000000\r\n\r\n" + largest + " ";
        assertThat(raw.sendBytes(promised.getBytes(StandardCharsets.UTF_8), false).status()).isEqualTo(413);
    }

    @Test
    void aBodyCutShortIs400AndNoError() {
        var raw = new RawHttp(port);
        var head = "POST /api/session HTTP/1.1\r\n" + raw.host() + "\r\nContent-Type: application/json\r\nContent-Length: 100\r\n"
                + "X-Request-Id: cut-short\r\n\r\n{\"name\":";
        assertThat(raw.sendBytes(head.getBytes(StandardCharsets.UTF_8), true).status()).isEqualTo(400);
        assertThat(log.events("unhandled_error")).isEmpty();
    }

    @Test
    void anotherSiteCannotSignAnybodyIn() {
        for (var headers : List.of(Map.of("Sec-Fetch-Site", "cross-site"), Map.of("Origin", "https://evil.example"))) {
            var all = new HashMap<>(headers);
            all.put("Content-Type", "application/json");
            var response = new Http(port, "").send("POST", "/api/session", "{\"name\":\"a@b\",\"password\":\"p\"}".getBytes(StandardCharsets.UTF_8), all);
            assertError(response, 403, "cross-site request refused");
        }
        assertThat(cognito.calls).isEmpty();
    }

    // --- cookies that count and cookies that don't ---

    @Test
    void aCookieThatIsNotOursCountsAsNoneAndIsCleared() {
        var sid = TokenMint.newSid();
        var token = FakeSignIn.token(c -> c.claim("sid", sid));
        assertThat(FakeSignIn.COOKIES.encrypt(SessionCookies.ACCESS, token)).isNotEqualTo(FakeSignIn.COOKIES.encrypt(SessionCookies.ACCESS, token));
        var good = FakeSignIn.COOKIES.encrypt(SessionCookies.ACCESS, token);
        assertThat(get("/api/session", SessionCookies.ACCESS + "=" + good + "; " + FakeSignIn.refreshCookie("refresh", sid)).status()).isEqualTo(200);
        var bytes = Base64.getUrlDecoder().decode(good);
        var bad = new ArrayList<>(List.of("", "x", "%%%", token, new SessionCookies(FakeSignIn.randomKey()).encrypt(SessionCookies.ACCESS, token),
                FakeSignIn.COOKIES.encrypt(SessionCookies.REFRESH + sid, token), good + "A".repeat(4_001 - good.length())));
        for (int i : new int[] {0, 11, 12, bytes.length / 2, bytes.length - 1}) {
            var changed = bytes.clone();
            changed[i] ^= 1;
            bad.add(Base64.getUrlEncoder().withoutPadding().encodeToString(changed));
        }
        for (var value : bad) {
            var response = get("/api/session", SessionCookies.ACCESS + "=" + value + "; " + FakeSignIn.refreshCookie("refresh", sid));
            assertError(response, 401, "authentication required");
            assertCleared(response);
        }
        var lonely = get("/api/session", FakeSignIn.cookie(null, "refresh"));
        assertThat(lonely.status()).isEqualTo(401);
        assertCleared(lonely);
        assertThat(cognito.calls).isEmpty();
    }

    @Test
    void aTokenThatDoesNotCountIsClearedWithoutACall() {
        var tokens = new ArrayList<>(Stream.<Function<Integer, String>>of(
                i -> FakeSignIn.token(c -> c.claim("token_use", "id")),
                i -> FakeSignIn.token(c -> c.claim("client_id", "another")),
                i -> FakeSignIn.token(c -> c.claim("cognito:groups", List.of("acme:admin", "acme:employee"))),
                i -> FakeSignIn.token(c -> c.claim("sid", null)),
                i -> TokenMint.sign(FakeSignIn.claims("anna@acme", Role.ADMIN, Duration.ZERO).build(), TokenMint.newKey("kid-1")),
                i -> FakeSignIn.MINT.sign(FakeSignIn.claims("anna@acme", Role.ADMIN, Duration.ofHours(8).plusSeconds(1)).build()))
                .map(make -> make.apply(0)).toList());
        for (var token : tokens) {
            var response = get("/api/version", FakeSignIn.cookie(token, "refresh"));
            assertError(response, 401, "authentication required");
            assertCleared(response);
        }
        assertThat(cognito.calls).isEmpty();
    }

    /**
     * A scan refreshed the token on its way and answers after the sign-out: the browser then holds a fresh access cookie
     * again, alone or next to the refresh cookie of whoever has signed in since.
     */
    @Test
    void anAnswerThatComesAfterTheSignOutSignsNobodyIn() {
        var late = FakeSignIn.token(c -> { });
        var ben = FakeSignIn.claims("ben@globex", Role.EMPLOYEE, Duration.ZERO).build();
        for (var age : List.of(Duration.ZERO, Duration.ofSeconds(301))) {
            var annas = FakeSignIn.claims("anna@acme", Role.ANALYST, age).build();
            var alone = FakeSignIn.cookie(FakeSignIn.MINT.sign(annas), null);
            for (var cookies : List.of(alone, alone + "; " + FakeSignIn.refreshCookie("bens-refresh", ben.getClaim("sid").toString()))) {
                for (var response : List.of(get("/api/session", cookies), get("/api/history", cookies),
                        send("POST", "/api/scan", cookies, null))) {
                    assertError(response, 401, "authentication required");
                    assertCleared(response);
                }
            }
        }
        assertThat(cognito.calls).as("nobody's refresh token is used").isEmpty();
        assertThat(get("/api/session", FakeSignIn.cookie(late, "refresh")).status()).as("a pair").isEqualTo(200);
    }

    // --- the refresh ---

    @Test
    void aStaleTokenIsRefreshedOnTheWay() throws Exception {
        var old = FakeSignIn.claims("anna@acme", Role.ANALYST, Duration.ofSeconds(301)).build();
        var fresh = FakeSignIn.claims("anna@acme", Role.EMPLOYEE, Duration.ZERO).subject(old.getSubject()).claim("sid", old.getStringClaim("sid"));
        cognito.on("AdminInitiateAuth", FakeCognito.tokens(FakeSignIn.MINT.sign(fresh.build()), null));
        var cookie = FakeSignIn.cookie(FakeSignIn.MINT.sign(old), "the-refresh-token");
        var response = get("/api/session", cookie);
        assertThat(response.status()).isEqualTo(200);
        assertThat(response.json().path("user").path("role").asString()).as("the role as it is now").isEqualTo("employee");
        assertThat(response.all("Set-Cookie")).singleElement().satisfies(c -> assertThat(c).matches(SessionCookies.ACCESS + SET));
        assertThat(cognito.operations()).containsExactly("AdminInitiateAuth");
        var asked = cognito.requests(AdminInitiateAuthRequest.class).getFirst();
        assertThat(asked.authFlow()).isEqualTo(AuthFlowType.REFRESH_TOKEN_AUTH);
        assertThat(asked.authParameters()).isEqualTo(Map.of("REFRESH_TOKEN", "the-refresh-token"));

        // Another person's or another sign-in's token is no answer to this one.
        for (var other : List.of(FakeSignIn.claims("anna@acme", Role.ANALYST, Duration.ZERO).claim("sid", old.getStringClaim("sid")),
                FakeSignIn.claims("anna@acme", Role.ANALYST, Duration.ZERO).subject(old.getSubject()),
                FakeSignIn.claims("ben@acme", Role.ANALYST, Duration.ZERO).subject(old.getSubject()).claim("sid", old.getStringClaim("sid")))) {
            cognito.on("AdminInitiateAuth", FakeCognito.tokens(FakeSignIn.MINT.sign(other.build()), null));
            var refused = get("/api/session", cookie);
            assertError(refused, 401, "authentication required");
            assertCleared(refused);
        }
    }

    @Test
    void aRefreshThatFails() {
        var cookie = FakeSignIn.cookie(staleToken(), "refresh");
        cognito.on("AdminInitiateAuth", FakeCognito.notAuthorized("Refresh Token has been revoked"));
        var refused = get("/api/version", cookie);
        assertError(refused, 401, "authentication required");
        assertCleared(refused);

        cognito.on("AdminInitiateAuth", ApiCallTimeoutException.create(2_000));
        var unavailable = get("/api/version", cookie);
        assertError(unavailable, 503, UNAVAILABLE);
        assertCookiesKept(unavailable);
        assertThat(log.events("idp_unavailable")).singleElement().satisfies(e -> assertThat(e)
                .containsEntry("error", "ApiCallTimeoutException").containsEntry("request_id", unavailable.header("X-Request-Id")));

        cognito.on("AdminInitiateAuth", FakeCognito.error(TooManyRequestsException.builder(), "x", TooManyRequestsException.class));
        var busy = get("/api/version", cookie);
        assertError(busy, 503, BUSY);
        assertThat(busy.header("Retry-After")).isEqualTo("2");
        assertCookiesKept(busy);

        cognito.on("AdminInitiateAuth", FakeCognito.tokens(FakeSignIn.token(c -> c.claim("sid", null)), null));
        var untracked = get("/api/version", cookie);
        assertError(untracked, 503, UNAVAILABLE);
        assertCookiesKept(untracked);
        assertThat(log.events("session_tracking_off")).hasSize(1);

        cognito.reset();
        var alone = get("/api/version", FakeSignIn.cookie(staleToken(), null));
        assertThat(alone.status()).isEqualTo(401);
        assertCleared(alone);
        assertThat(cognito.calls).as("nothing to refresh with").isEmpty();
    }

    // --- signing out ---

    @Test
    void aSignOutEndsExactlyThisSession() throws Exception {
        for (var age : List.of(Duration.ZERO, Duration.ofSeconds(301))) {
            for (var refresh : new String[] {"refresh", null}) {
                cognito.reset();
                var claims = FakeSignIn.claims("anna@acme", Role.ANALYST, age).build();
                var response = signOut(FakeSignIn.cookie(FakeSignIn.MINT.sign(claims), refresh));
                assertSignedOut(response, "ended");
                assertThat(line(response)).containsEntry("org", "acme").containsEntry("user_sub", claims.getSubject());
                assertThat(cognito.operations()).containsExactly("AdminRevokeUserSession");
                var revoked = cognito.requests(AdminRevokeUserSessionRequest.class).getFirst();
                assertThat(revoked.username()).isEqualTo("anna@acme");
                assertThat(revoked.sessionId()).isEqualTo(claims.getStringClaim("sid"));
                assertThat(log.lines().toString()).doesNotContain(claims.getStringClaim("sid"));
            }
        }
    }

    private void assertSignedOut(Response response, String session) {
        assertThat(response.status()).isEqualTo(200);
        assertThat(response.text()).isEqualTo("{\"status\":\"signed out\"}");
        assertCleared(response);
        assertThat(line(response)).containsEntry("session", session);
    }

    @Test
    void aSignOutWithNothingToEndMakesNoCall() {
        for (var cookie : new String[] {null, SessionCookies.ACCESS + "=x", FakeSignIn.cookie(null, "refresh"),
                FakeSignIn.cookie(FakeSignIn.token(c -> c.claim("sid", null)), "refresh"),
                FakeSignIn.cookie(FakeSignIn.MINT.sign(FakeSignIn.claims("anna@acme", Role.ADMIN, Duration.ofHours(9)).build()), "refresh")}) {
            assertSignedOut(signOut(cookie), "none");
        }
        assertThat(cognito.calls).isEmpty();
    }

    @Test
    void aSessionThatHadAlreadyEndedIsASuccess() {
        for (var gone : List.<RuntimeException>of(FakeCognito.error(ResourceNotFoundException.builder(), "x", ResourceNotFoundException.class),
                FakeCognito.error(UserNotFoundException.builder(), "x", UserNotFoundException.class))) {
            cognito.on("AdminRevokeUserSession", gone);
            assertSignedOut(signOut(FakeSignIn.cookie(FakeSignIn.token(c -> { }), "refresh")), "already_ended");
        }
    }

    /** IAM's refusals have no class of their own in the SDK, only a code. */
    private static RuntimeException refusedByIam(int status, String code) {
        return CognitoIdentityProviderException.builder().statusCode(status)
                .awsErrorDetails(AwsErrorDetails.builder().errorCode(code).errorMessage("x").build()).build();
    }

    static Stream<Arguments> failures() {
        return Stream.of(
                Arguments.of("Cognito's NotAuthorizedException", FakeCognito.notAuthorized("x"), "idp_unavailable"),
                Arguments.of("IAM's AccessDeniedException", refusedByIam(403, "AccessDeniedException"), "idp_unavailable"),
                Arguments.of("IAM's NotAuthorized", refusedByIam(401, "NotAuthorized"), "idp_unavailable"),
                Arguments.of("tracking off", FakeCognito.error(OperationNotEnabledException.builder(), "x", OperationNotEnabledException.class),
                        "session_tracking_off"),
                Arguments.of("throttled", FakeCognito.error(TooManyRequestsException.builder(), "x", TooManyRequestsException.class), "idp_busy"),
                Arguments.of("a timeout", ApiCallTimeoutException.create(2_000), "idp_unavailable"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("failures")
    void aSessionThatCouldNotBeEndedIsSaidOpenly(String what, RuntimeException failure, String event) throws Exception {
        cognito.on("AdminRevokeUserSession", failure);
        var claims = FakeSignIn.claims("anna@acme", Role.ANALYST, Duration.ZERO).build();
        assertNotEnded(signOut(FakeSignIn.cookie(FakeSignIn.MINT.sign(claims), "refresh")));
        assertThat(log.events(event)).as(what).hasSize(1);
        assertThat(log.lines().toString()).doesNotContain(claims.getStringClaim("sid"));
    }

    private void assertNotEnded(Response response) {
        assertError(response, 503, "this browser is signed out, but the sign-in service could not end its session;"
                + " it ends by itself within 8 hours, or at once when you change your password");
        assertThat(line(response)).containsEntry("session", "not_ended");
        assertThat(response.header("Retry-After")).as("the cookies are gone: nothing to try again").isNull();
        assertCleared(response);
    }

    // --- the own password ---

    @Test
    void aPasswordChangeSignsThePersonOutEverywhere() {
        var response = changePassword(FakeSignIn.cookieOf("anna@acme", Role.EMPLOYEE), PASSWORD, OWN);
        assertThat(response.status()).isEqualTo(200);
        assertThat(response.text()).isEqualTo("{\"status\":\"password changed\"}");
        assertCleared(response);
        assertThat(cognito.operations()).containsExactly("AdminInitiateAuth", "AdminUserGlobalSignOut", "AdminSetUserPassword",
                "AdminUserGlobalSignOut");
        assertThat(cognito.requests(AdminInitiateAuthRequest.class).getFirst().authParameters())
                .isEqualTo(Map.of("USERNAME", "anna@acme", "PASSWORD", PASSWORD));
        var set = cognito.requests(AdminSetUserPasswordRequest.class).getFirst();
        assertThat(List.of(set.username(), set.password(), set.permanent())).containsExactly("anna@acme", OWN, true);
    }

    @Test
    void aWrongCurrentPasswordSignsOutEverywhereButALockedAccountStays() {
        var cookie = FakeSignIn.cookieOf("anna@acme", Role.EMPLOYEE);
        cognito.on("AdminInitiateAuth", FakeCognito.notAuthorized("Incorrect username or password."));
        for (boolean signOutFails : List.of(false, true)) {
            if (signOutFails) {
                cognito.on("AdminUserGlobalSignOut", ApiCallTimeoutException.create(2_000));
            }
            var wrong = changePassword(cookie, "not the password", OWN);
            assertError(wrong, 401, "the current password is wrong, sign in again");
            assertCleared(wrong);
        }
        assertThat(cognito.operations()).containsExactly("AdminInitiateAuth", "AdminUserGlobalSignOut", "AdminInitiateAuth", "AdminUserGlobalSignOut");
        cognito.reset();
        cognito.on("AdminInitiateAuth", FakeCognito.notAuthorized("Password attempts exceeded"));
        var locked = changePassword(cookie, PASSWORD, OWN);
        assertError(locked, 429, "too many wrong passwords for this name; try again in up to 15 minutes");
        assertCookiesKept(locked);
        assertThat(cognito.operations()).containsExactly("AdminInitiateAuth");
    }

    @Test
    void aPasswordChangeThatBreaksOffSaysWhatHolds() {
        var cookie = FakeSignIn.cookieOf("anna@acme", Role.EMPLOYEE);
        for (var chosen : List.of("too short", PASSWORD, OWN + " ")) {
            assertThat(changePassword(cookie, PASSWORD, chosen).status()).isEqualTo(400);
        }
        assertError(changePassword(cookie, "", OWN), 400, "send the current and the new password");
        assertThat(cognito.calls).isEmpty();

        cognito.on("AdminUserGlobalSignOut", ApiCallTimeoutException.create(2_000));
        var nothing = changePassword(cookie, PASSWORD, OWN);
        assertError(nothing, 503, UNAVAILABLE);
        assertCookiesKept(nothing);
        assertThat(cognito.operations()).doesNotContain("AdminSetUserPassword");

        cognito.reset();
        cognito.on("AdminSetUserPassword", FakeCognito.error(InvalidPasswordException.builder(), "x", InvalidPasswordException.class));
        assertError(changePassword(cookie, PASSWORD, OWN), 400, "the sign-in service refused this password; choose another");
        // No answer in time: Cognito may have changed it all the same, so everybody is signed out here too.
        cognito.on("AdminSetUserPassword", ApiCallTimeoutException.create(2_000));
        for (boolean signOutFails : List.of(false, true)) {
            cognito.calls.clear();
            cognito.on("AdminUserGlobalSignOut", request -> signOutFails && cognito.operations().contains("AdminSetUserPassword")
                    ? ApiCallTimeoutException.create(2_000) : AdminUserGlobalSignOutResponse.builder().build());
            var unknown = changePassword(cookie, PASSWORD, OWN);
            assertError(unknown, 503, "the password may have been changed; sign in with the new one, or else with the old one");
            assertCleared(unknown);
            assertThat(cognito.operations()).containsExactly("AdminInitiateAuth", "AdminUserGlobalSignOut", "AdminSetUserPassword",
                    "AdminUserGlobalSignOut");
        }

        cognito.reset();
        cognito.on("AdminUserGlobalSignOut", request -> cognito.operations().contains("AdminSetUserPassword")
                ? ApiCallTimeoutException.create(2_000) : AdminUserGlobalSignOutResponse.builder().build());
        var changed = changePassword(cookie, PASSWORD, OWN);
        assertError(changed, 503, "the password was changed; sign in again");
        assertCleared(changed);
    }

    // --- the budgets ---

    @Test
    void aFloodOfSignInsStopsNobodyElse() throws Exception {
        var release = new CountDownLatch(1);
        var refreshed = FakeSignIn.claims("anna@acme", Role.ANALYST, Duration.ZERO);
        var old = FakeSignIn.claims("anna@acme", Role.ANALYST, Duration.ofSeconds(301)).subject("sub").build();
        cognito.on("AdminInitiateAuth", request -> {
            if (((AdminInitiateAuthRequest) request).authFlow() == AuthFlowType.REFRESH_TOKEN_AUTH) {
                return FakeCognito.tokens(FakeSignIn.MINT.sign(refreshed.subject("sub").claim("sid", old.getClaim("sid")).build()), null);
            }
            await(release);
            return FakeCognito.notAuthorized("Incorrect username or password.");
        });
        try (var threads = Executors.newCachedThreadPool()) {
            try {
                var held = holdTwo(threads, () -> signIn("anna@acme", PASSWORD));
                long started = System.nanoTime();
                var third = signIn("anna@acme", PASSWORD);
                assertThat(Duration.ofNanos(System.nanoTime() - started)).as("without waiting").isLessThan(Duration.ofSeconds(1));
                assertTooBusy(third);
                assertThat(get("/api/session", FakeSignIn.cookie(FakeSignIn.MINT.sign(old), "refresh")).status()).as("a refresh").isEqualTo(200);
                assertThat(signOut(FakeSignIn.cookie(FakeSignIn.MINT.sign(old), null)).status()).as("a sign-out").isEqualTo(200);
                release.countDown();
                for (var answer : held) {
                    assertThat(answer.get().status()).isEqualTo(401);
                }
                assertThat(signIn("anna@acme", PASSWORD).status()).as("the places are free again").isEqualTo(401);
            } finally {
                release.countDown();
            }
        }
    }

    /** Starts two requests and waits until both are inside the fake. */
    private List<Future<Response>> holdTwo(ExecutorService threads, java.util.concurrent.Callable<Response> request) throws InterruptedException {
        int before = cognito.calls.size();
        var held = List.of(threads.submit(request), threads.submit(request));
        while (cognito.calls.size() < before + 2) {
            Thread.sleep(10);
        }
        return held;
    }

    private static void await(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
        }
    }

    @Test
    void theSixthSignInOfASecondIsRefused() {
        cognito.on("AdminInitiateAuth", FakeCognito.notAuthorized("Incorrect username or password."));
        signIn("anna@acme", PASSWORD); // the clock moves on, then stands still
        FakeSignIn.TIME_STANDS_STILL.set(true);
        var answers = Stream.generate(() -> signIn("anna@acme", PASSWORD).status()).limit(6).toList();
        assertThat(answers).containsExactly(401, 401, 401, 401, 429, 429); // the first one counts too
    }

    @Test
    void aSignOutWhileSixteenRefreshesHangSaysThatTheSessionLivesOn() throws Exception {
        var release = new CountDownLatch(1);
        cognito.on("AdminInitiateAuth", request -> {
            await(release);
            return FakeCognito.notAuthorized("x");
        });
        try (var threads = Executors.newCachedThreadPool()) {
            try {
                var stale = FakeSignIn.cookie(staleToken(), "refresh");
                for (int i = 0; i < 16; i += 2) {
                    holdTwo(threads, () -> get("/api/version", stale));
                }
                assertNotEnded(signOut(FakeSignIn.cookieOf("ben@acme", Role.EMPLOYEE)));
            } finally {
                release.countDown();
            }
        }
    }

    @Test
    void twentyRequestsWithOneStaleTokenMakeAtMostSixteenRefreshes() throws Exception {
        var release = new CountDownLatch(1);
        cognito.on("AdminInitiateAuth", request -> {
            await(release);
            return FakeCognito.notAuthorized("x");
        });
        var cookie = FakeSignIn.cookie(staleToken(), "refresh");
        try (var threads = Executors.newCachedThreadPool()) {
            try {
                var answers = new ArrayList<Future<Response>>();
                for (int i = 0; i < 20; i++) {
                    answers.add(threads.submit(() -> get("/api/version", cookie)));
                }
                while (answers.stream().filter(Future::isDone).count() < 4 || cognito.calls.size() < 16) {
                    Thread.sleep(10);
                }
                for (var answer : answers.stream().filter(Future::isDone).toList()) {
                    assertError(answer.get(), 503, BUSY);
                    assertThat(answer.get().header("Retry-After")).isEqualTo("2");
                }
                assertThat(cognito.calls).hasSize(16);
                release.countDown();
                for (var answer : answers) {
                    assertThat(answer.get().status()).isIn(401, 503);
                }
            } finally {
                release.countDown();
            }
        }
    }
}
