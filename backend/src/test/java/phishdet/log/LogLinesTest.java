package phishdet.log;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.spi.LoggingEvent;
import tools.jackson.databind.json.JsonMapper;

/** The two kinds of log line: the app's events and the framework's lines. */
class LogLinesTest {

    private static final JsonMapper JSON = JsonMapper.shared();

    @Test
    void appEventsAreOneJsonObjectWithEventTsAndLevelFirst() {
        try (var log = EventLog.capture()) {
            EventLog.warn("cache_failed", "error", "TimeoutError", "request_id", "abc");
            var line = log.lines().getFirst();
            assertThat(line.keySet()).containsExactly("event", "ts", "level", "error", "request_id");
            assertThat(line).containsEntry("event", "cache_failed").containsEntry("level", "WARN");
        }
    }

    @Test
    void frameworkWarningsKeepOnlyTheErrorClass() {
        var logger = new LoggerContext().getLogger("org.postgresql.Driver");
        var warning = new LoggingEvent("x", logger, Level.WARN, "Connection to 10.0.0.5:5432 refused",
                new IllegalStateException("10.0.0.5 refused"), null);
        var line = new SpringLogFormatter().format(warning);
        assertThat(line).endsWith("\n").doesNotContain("10.0.0.5");
        var json = JSON.readTree(line);
        assertThat(json.path("event").asString()).isEqualTo("spring");
        assertThat(json.path("level").asString()).isEqualTo("WARN");
        assertThat(json.path("error").asString()).isEqualTo("IllegalStateException"); // as EventLog.errorName writes it
        assertThat(json.has("message")).isFalse();
    }

    @Test
    void frameworkInfoLinesKeepTheirMessage() {
        var logger = new LoggerContext().getLogger("org.springframework.boot.tomcat.TomcatWebServer");
        var info = new LoggingEvent("x", logger, Level.INFO, "Tomcat started on port {}", null, new Object[] {8000});
        var json = JSON.readTree(new SpringLogFormatter().format(info));
        assertThat(json.path("message").asString()).isEqualTo("Tomcat started on port 8000");
        assertThat(json.path("logger").asString()).isEqualTo("org.springframework.boot.tomcat.TomcatWebServer");
    }
}
