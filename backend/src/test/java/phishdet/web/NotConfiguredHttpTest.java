package phishdet.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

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

    /** The errors of the first history read and the first call of the detector, or null. Waits for their lines. */
    static List<Object> errorsOfTheWarmUp(EventLog.Capture log) throws InterruptedException {
        for (int i = 0; i < 300 && log.events("detector_warmed_up").isEmpty(); i++) {
            Thread.sleep(100);
        }
        return Stream.of("history_warmed_up", "detector_warmed_up").map(event -> log.events(event).getFirst().get("error")).toList();
    }

    /** Both are looked for under their default names, which nothing has here. */
    @Test
    void startsWithoutADatabaseAndADetector() throws InterruptedException {
        assertThat(new Http(port, "").get("/healthz", Map.of()).status()).isEqualTo(200);
        assertThat(errorsOfTheWarmUp(log)).containsExactly("CannotCreateTransactionException", "Unavailable");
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
