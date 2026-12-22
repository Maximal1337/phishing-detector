package phishdet.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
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

/** Without any setting the image starts and is healthy, but the API is closed: there is no way to run it without sign-in. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class NotConfiguredHttpTest {

    static EventLog.Capture log;

    @TestConfiguration
    static class Config {
        @Bean
        @Primary
        Env testEnv() {
            return new Env(Map.of());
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
    void everyApiPathIs503AndHealthzIs200() {
        var http = new Http(port, "");
        assertThat(http.get("/healthz", Map.of()).status()).isEqualTo(200);
        assertThat(http.get("/no/such/path", Map.of()).status()).isEqualTo(404);
        for (var call : List.of("GET /api/version", "GET /api/history", "POST /api/scan", "GET /api/session", "POST /api/session",
                "DELETE /api/session", "GET /api/no/such/path")) {
            var response = http.send(call.split(" ")[0], call.split(" ")[1], null, Map.of());
            assertThat(response.status()).as(call).isEqualTo(503);
            assertThat(response.text()).isEqualTo("{\"error\":\"sign-in is not configured\"}");
        }
        assertThat(log.events("sign_in_not_configured")).singleElement().satisfies(e -> assertThat(e).containsEntry("level", "WARN"));
    }
}
