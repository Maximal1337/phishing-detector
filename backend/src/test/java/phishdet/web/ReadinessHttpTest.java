package phishdet.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.availability.AvailabilityChangeEvent;
import org.springframework.boot.availability.ReadinessState;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.web.servlet.DispatcherServlet;

import phishdet.config.Env;
import phishdet.log.EventLog;
import phishdet.testing.Http;
import phishdet.testing.StuckServer;
import phishdet.testing.StuckServer.Behaviour;

/** An instance that starts while the database and the detector take connections and stay silent: up at once, ready later. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Timeout(60)
class ReadinessHttpTest {

    private static final StuckServer DATABASE = new StuckServer(Behaviour.SAYS_NOTHING);
    private static final StuckServer DETECTOR = new StuckServer(Behaviour.SAYS_NOTHING);
    private static final List<String> WHILE_IT_WARMS_UP = new ArrayList<>();

    private static EventLog.Capture log;

    @TestConfiguration
    static class Config {
        @Bean
        @Primary
        Env testEnv() {
            var port = DATABASE.url().substring(DATABASE.url().lastIndexOf(':') + 1);
            return new Env(Map.of("DB_HOST", "127.0.0.1", "DB_PORT", port, "DETECTOR_URL", DETECTOR.url()));
        }

        /** Runs when the port is open, before the runner that waits for the warm-up. */
        @Bean
        @Order(0)
        ApplicationRunner early(Environment spring, DispatcherServlet servlet) {
            return arguments -> {
                WHILE_IT_WARMS_UP.add("handlers " + (servlet.getHandlerMappings() == null ? "missing" : "there"));
                var http = new Http(Integer.parseInt(spring.getRequiredProperty("local.server.port")), "");
                for (var path : List.of("/healthz", "/readyz")) {
                    var response = http.get(path, Map.of());
                    WHILE_IT_WARMS_UP.add(path + " " + response.status() + " " + response.text());
                }
            };
        }
    }

    @LocalServerPort
    int port;

    @BeforeAll
    static void capture() {
        log = EventLog.capture(); // open before the context starts, to see its start-up lines
    }

    @AfterAll
    static void close() throws Exception {
        log.close();
        DATABASE.close();
        DETECTOR.close();
    }

    @Test
    void nobodyIsSentToItBeforeItsFirstCallsAreOverAndThenItIsReadyWithoutThem() throws InterruptedException {
        assertThat(WHILE_IT_WARMS_UP).containsExactly("handlers there", "/healthz 200 {\"status\":\"ok\"}", "/readyz 503 {\"error\":\"not ready\"}");
        assertThat(log.events("detector_warmed_up")).as("Spring waited for it").hasSize(1);
        assertThat(log.events("api_started")).singleElement()
                .satisfies(e -> assertThat(e).containsKeys("processors", "max_heap_mb"));
        assertThat(NotConfiguredHttpTest.errorsOfTheWarmUp(log)).containsExactly("CannotCreateTransactionException", "Unavailable");
        assertThat(log.events("connections_opened")).as("not tried when the first one failed").isEmpty();
        assertThat(DATABASE.requests.get()).isPositive();
        assertThat(DETECTOR.requests.get()).isPositive();
        var ready = new Http(port, "").get("/readyz", Map.of());
        assertThat(ready.status() + " " + ready.text()).isEqualTo("200 {\"status\":\"ok\"}");
    }

    /** As Spring does it when the instance is told to stop. */
    @Test
    void anInstanceThatStopsIsNotReady(@Autowired ApplicationContext context) {
        var http = new Http(port, "");
        AvailabilityChangeEvent.publish(context, ReadinessState.REFUSING_TRAFFIC);
        try {
            assertThat(http.get("/readyz", Map.of()).status()).isEqualTo(503);
            assertThat(http.get("/healthz", Map.of()).status()).isEqualTo(200);
        } finally {
            AvailabilityChangeEvent.publish(context, ReadinessState.ACCEPTING_TRAFFIC);
        }
        assertThat(http.get("/readyz", Map.of()).status()).isEqualTo(200);
    }
}
