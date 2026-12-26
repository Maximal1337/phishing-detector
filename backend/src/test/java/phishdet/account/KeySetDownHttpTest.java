package phishdet.account;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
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
import phishdet.testing.Http;
import phishdet.testing.StuckServer;
import phishdet.testing.StuckServer.Behaviour;

/** An instance that started while the pool's key set is silent, so it never had a key to check a token with. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(FakeSignIn.class)
class KeySetDownHttpTest {

    private static final StuckServer KEYS = new StuckServer(Behaviour.SAYS_NOTHING);

    @TestConfiguration
    static class Config {
        @Bean
        @Primary
        Env testEnv() {
            var values = new HashMap<>(FakeSignIn.SETTINGS);
            values.put("COGNITO_JWKS_URL", KEYS.url());
            return new Env(values);
        }
    }

    @AfterAll
    static void close() throws IOException {
        KEYS.close();
    }

    @LocalServerPort
    int port;
    @Autowired
    FakeCognito cognito;

    /** Nobody loses a sign-in over it: the cookies stay, except when the person asked for the sign-out. */
    @Test
    void nobodyIsSignedOutAndASignOutSaysWhatItCouldNotDo() {
        var http = new Http(port, FakeSignIn.cookieOf("anna@acme", Role.ANALYST));
        assertThat(KEYS.requests.get()).as("one try at start, and the instance is ready without the keys").isEqualTo(1);
        assertThat(http.get("/readyz", Map.of()).status()).isEqualTo(200);
        try (var log = EventLog.capture()) {
            for (int i = 1; i <= 2; i++) {
                var response = http.get("/api/version");
                assertThat(response.status()).as(response.text()).isEqualTo(503);
                assertThat(response.text()).isEqualTo("{\"error\":\"the sign-in service is unavailable, try again in a minute\"}");
                assertThat(response.all("Set-Cookie")).isEmpty();
                assertThat(response.header("Retry-After")).as("two fetches in 30 s, then none").isEqualTo(i == 2 ? "30" : null);
            }
            var signedOut = http.send("DELETE", "/api/session", null, Map.of("Cookie", FakeSignIn.cookieOf("anna@acme", Role.ANALYST)));
            assertThat(signedOut.status()).isEqualTo(503);
            assertThat(signedOut.json().path("error").asString()).startsWith("this browser is signed out, but");
            assertThat(signedOut.header("Retry-After")).isNull();
            assertThat(signedOut.all("Set-Cookie")).hasSize(2).allSatisfy(c -> assertThat(c).contains("=; Path=/; Max-Age=0"));
            assertThat(log.events("jwks_unavailable")).as("one line for each fetch, not for each request").hasSize(1);
            assertThat(cognito.calls).isEmpty();

            cognito.on("AdminInitiateAuth", FakeCognito.tokens(FakeSignIn.token(c -> { }), "refresh"));
            var signIn = http.send("POST", "/api/session", "{\"name\":\"anna@acme\",\"password\":\"p\"}".getBytes(StandardCharsets.UTF_8),
                    Map.of("Content-Type", "application/json"));
            assertThat(signIn.status()).isEqualTo(503);
            assertThat(signIn.all("Set-Cookie")).isEmpty();
            assertThat(http.get("/healthz", Map.of()).status()).isEqualTo(200);
        }
    }
}
