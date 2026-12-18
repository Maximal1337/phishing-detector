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
import phishdet.testing.Http;

/**
 * Without BASIC_AUTH_USER and BASIC_AUTH_PASSWORD (only one is set here) auth is off for local runs, and the start
 * says so (auth_disabled); without DB_HOST the history is in memory (history_in_memory). Without a detector,
 * /healthz still answers and /api/version is 503.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AuthOffHttpTest {

    static EventLog.Capture log;

    @TestConfiguration
    static class Config {
        @Bean
        @Primary
        Env testEnv() {
            return new Env(Map.of("BASIC_AUTH_USER", "reviewer", "DETECTOR_URL", "http://127.0.0.1:9"));
        }
    }

    @LocalServerPort
    int port;

    @BeforeAll
    static void capture() {
        log = EventLog.capture(); // open before the context starts, to see its start-up lines
    }

    @AfterAll
    static void release() {
        log.close();
    }

    @Test
    void everythingIsOpenAndTheStartSaysSo() {
        var http = new Http(port);
        assertThat(http.get("/api/history", Map.of()).status()).isEqualTo(200);
        assertThat(http.get("/healthz", Map.of()).status()).isEqualTo(200);
        var version = http.get("/api/version", Map.of());
        assertThat(version.status()).isEqualTo(503); // the detector was never reached
        assertThat(version.json().path("error").asString()).isEqualTo("the analysis service is unavailable");
        assertThat(log.events("auth_disabled")).hasSize(1);
        assertThat(log.events("history_in_memory")).hasSize(1);
        assertThat(log.events("detector_unavailable")).anySatisfy(e -> assertThat(e).containsEntry("reason", "connect"));
    }
}
