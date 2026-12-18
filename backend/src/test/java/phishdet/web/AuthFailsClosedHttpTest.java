package phishdet.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

import phishdet.config.Env;
import phishdet.log.EventLog;
import phishdet.security.OperatorCredentials;
import phishdet.testing.Http;

/**
 * test_auth_fails_closed_when_the_secret_cannot_be_read: a credentials source that throws (as the Secrets Manager
 * provider of the AWS track may) gives 503 on every path but /healthz, and is logged without its message.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AuthFailsClosedHttpTest {

    static EventLog.Capture log;

    @TestConfiguration
    static class Config {
        @Bean
        @Primary
        Env testEnv() {
            return new Env(Map.of("DETECTOR_URL", "http://127.0.0.1:9"));
        }

        @Bean
        @Primary
        OperatorCredentials failingCredentials() {
            return () -> {
                throw new IllegalStateException("secret at 10.0.0.5 unreadable");
            };
        }
    }

    @LocalServerPort
    int port;

    @BeforeAll
    static void capture() {
        log = EventLog.capture();
    }

    @AfterAll
    static void release() {
        log.close();
    }

    @Test
    void everyPathButHealthzIs503() {
        var http = new Http(port);
        for (var path : new String[] {"/", "/api/version", "/api/history", "/no/such/path"}) {
            var response = http.get(path);
            assertThat(response.status()).as(path).isEqualTo(503);
            assertThat(response.json().toString()).isEqualTo("{\"error\":\"authentication is unavailable\"}");
            assertThat(response.header("Cache-Control")).isEqualTo("no-store");
        }
        assertThat(http.get("/healthz", Map.of()).status()).isEqualTo(200);
        assertThat(log.events("auth_secret_unavailable")).isNotEmpty()
                .allSatisfy(e -> assertThat(e).containsEntry("error", "IllegalStateException"));
        assertThat(log.lines().toString()).doesNotContain("10.0.0.5");
    }
}
