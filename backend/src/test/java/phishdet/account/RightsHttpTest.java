package phishdet.account;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.Consumer;

import com.nimbusds.jwt.JWTClaimsSet;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import phishdet.config.Env;
import phishdet.testing.FakeCognito;
import phishdet.testing.Http;

/** Who may call what: every endpoint the app has, as everybody it can meet. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(FakeSignIn.class)
@Timeout(120)
class RightsHttpTest {

    private enum Needs { NOTHING, EMPLOYEE, ADMIN }

    /** An endpoint that isn't here fails the test: whoever adds one says here who may call it. */
    private static final Map<String, Needs> ENDPOINTS = Map.ofEntries(
            Map.entry("GET /", Needs.NOTHING), Map.entry("GET /history", Needs.NOTHING), Map.entry("GET /dashboard", Needs.NOTHING),
            Map.entry("GET /password", Needs.NOTHING), Map.entry("GET /accounts", Needs.NOTHING), // the page's files: no data
            Map.entry("GET /healthz", Needs.NOTHING), Map.entry("GET /readyz", Needs.NOTHING),
            Map.entry("POST /api/session", Needs.NOTHING), Map.entry("DELETE /api/session", Needs.NOTHING),
            Map.entry("GET /api/session", Needs.EMPLOYEE), Map.entry("PUT /api/session/password", Needs.EMPLOYEE),
            Map.entry("POST /api/scan", Needs.EMPLOYEE), Map.entry("GET /api/history", Needs.EMPLOYEE),
            Map.entry("GET /api/version", Needs.EMPLOYEE),
            Map.entry("GET /api/users", Needs.ADMIN), Map.entry("POST /api/users", Needs.ADMIN),
            Map.entry("PATCH /api/users/{id}", Needs.ADMIN), Map.entry("POST /api/users/{id}/password", Needs.ADMIN));

    @TestConfiguration
    static class Config {
        @Bean
        @Primary
        Env testEnv() {
            var values = new HashMap<>(FakeSignIn.SETTINGS);
            values.put("DETECTOR_URL", "http://127.0.0.1:9");
            return new Env(values);
        }
    }

    @LocalServerPort
    int port;
    @Autowired
    FakeCognito cognito;
    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    RequestMappingHandlerMapping mapping;

    @BeforeEach
    void start() {
        cognito.reset();
        cognito.on("AdminInitiateAuth", FakeCognito.notAuthorized("Refresh Token has been revoked"));
    }

    private List<String> endpoints() {
        return mapping.getHandlerMethods().keySet().stream().flatMap(info -> {
            var methods = info.getMethodsCondition().getMethods();
            return info.getPatternValues().stream().flatMap(path -> methods.stream().map(method -> method + " " + path));
        }).filter(endpoint -> !endpoint.endsWith(" /error")).toList(); // Tomcat's own way to an error's text
    }

    private static String signedIn(Consumer<JWTClaimsSet.Builder> change) {
        var claims = FakeSignIn.claims("anna@acme", Role.ADMIN, Duration.ZERO);
        change.accept(claims);
        return FakeSignIn.cookie(FakeSignIn.MINT.sign(claims.build()), "refresh-token");
    }

    private int status(String endpoint, String cookie) {
        var parts = endpoint.split(" ");
        var path = parts[1].replace("{id}", UUID.randomUUID().toString());
        return new Http(port, "").send(parts[0], path, null, cookie == null ? Map.of() : Map.of("Cookie", cookie)).status();
    }

    @Test
    void everyEndpointLetsInOnlyWhoItNames() {
        assertThat(endpoints()).containsExactlyInAnyOrderElementsOf(ENDPOINTS.keySet());
        var nobodies = new TreeMap<String, String>(Map.of(
                "a token with no role group", signedIn(c -> c.claim("cognito:groups", List.of())),
                "a token with two", signedIn(c -> c.claim("cognito:groups", List.of("acme:admin", "acme:employee"))),
                "a token with another organisation's role", signedIn(c -> c.claim("cognito:groups", List.of("globex:admin"))),
                "a token of another client", signedIn(c -> c.claim("client_id", "another-client"))));
        nobodies.put("nobody", null);
        ENDPOINTS.forEach((endpoint, needs) -> {
            nobodies.forEach((who, cookie) -> assertAccess(endpoint, who, cookie, needs == Needs.NOTHING ? 0 : 401));
            for (var role : Role.values()) {
                boolean allowed = needs != Needs.ADMIN || role == Role.ADMIN;
                assertAccess(endpoint, "an " + role, FakeSignIn.cookieOf("anna@acme", role), allowed ? 0 : 403);
            }
        });
    }

    /** {@code refused}: 401 or 403, or 0 when the call must get past the rights, whatever it then answers. */
    private void assertAccess(String endpoint, String who, String cookie, int refused) {
        cognito.calls.clear();
        int status = status(endpoint, cookie);
        if (refused != 0) {
            assertThat(status).as(endpoint + " as " + who).isEqualTo(refused);
            assertThat(cognito.calls).as("no call for " + endpoint + " as " + who).isEmpty();
        } else {
            assertThat(status).as(endpoint + " as " + who).isNotEqualTo(403);
            if (!endpoint.contains("/api/users/")) { // those writes ask Cognito first, and here it signs everybody out
                assertThat(status).as(endpoint + " as " + who).isNotEqualTo(401);
            }
        }
    }

    /** A header that leaves no room for JSON must not turn an answer into a 500 after the work is done. */
    @Test
    void noEndpointMindsTheAcceptHeader() {
        var cookie = FakeSignIn.cookieOf("anna@acme", Role.ADMIN);
        for (var accept : List.of("text/html", "image/png", "nonsense")) {
            for (var endpoint : ENDPOINTS.keySet()) {
                var parts = endpoint.split(" ");
                var headers = Map.of("Cookie", cookie, "Accept", accept);
                var path = parts[1].replace("{id}", UUID.randomUUID().toString());
                var response = new Http(port, "").send(parts[0], path, null, headers);
                assertThat(response.status()).as(endpoint + " for " + accept + ": " + response.text())
                        .isEqualTo(status(endpoint, cookie)).isNotEqualTo(500);
            }
        }
    }

    @Test
    void aPathThatDoesNotExistSaysNothingToAStranger() {
        for (var path : List.of("/api/nothing", "/api/users/x/y", "/api")) {
            assertThat(status("GET " + path, null)).as(path).isEqualTo(401);
        }
        assertThat(status("GET /api/nothing", FakeSignIn.cookieOf("anna@acme", Role.EMPLOYEE))).isEqualTo(404);
        assertThat(status("GET /api/users/x/y", FakeSignIn.cookieOf("anna@acme", Role.EMPLOYEE))).isEqualTo(403);
        assertThat(status("GET /nothing", null)).isEqualTo(404);
        assertThat(status("GET /api/%76ersion", null)).isEqualTo(401);
        assertThat(status("GET //api/version", FakeSignIn.cookieOf("anna@acme", Role.ADMIN))).isEqualTo(400);
        assertThat(status("GET /api;a=1/version", FakeSignIn.cookieOf("anna@acme", Role.ADMIN))).isEqualTo(400);
    }
}
