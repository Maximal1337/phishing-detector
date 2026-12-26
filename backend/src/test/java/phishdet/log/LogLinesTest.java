package phishdet.log;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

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
    void theCauseIsTheClassAtTheBottomAndNullWhenThereIsNone() {
        var bottom = new IllegalArgumentException("db.internal");
        assertThat(EventLog.causeName(new IllegalStateException(new RuntimeException(bottom)))).isEqualTo("IllegalArgumentException");
        assertThat(EventLog.causeName(bottom)).isNull();
        var ring = new RuntimeException();
        ring.initCause(new IllegalStateException(ring));
        EventLog.causeName(ring); // ends
    }

    /** Stdout is stuck on the first line: the others go on at once, and their lines come out whole when it moves again. */
    @Test
    @Timeout(30)
    void nobodyWaitsForTheLineOfAnother() throws Exception {
        var stdout = System.out;
        var written = new ByteArrayOutputStream();
        var stuck = new CountDownLatch(1);
        var free = new CountDownLatch(1);
        System.setOut(new PrintStream(written, true, StandardCharsets.UTF_8) {
            @Override
            public void print(String line) {
                stuck.countDown();
                try {
                    free.await();
                } catch (InterruptedException impossible) {
                    throw new IllegalStateException(impossible);
                }
                super.print(line);
            }
        });
        try {
            var first = Thread.ofVirtual().start(() -> EventLog.info("line", "n", 0));
            stuck.await();
            var others = IntStream.rangeClosed(1, 200).mapToObj(n -> Thread.ofVirtual().start(() -> EventLog.info("line", "n", n))).toList();
            for (var other : others) {
                assertThat(other.join(Duration.ofSeconds(5))).as("done while stdout is stuck").isTrue();
            }
            free.countDown();
            first.join();
        } finally {
            free.countDown();
            System.setOut(stdout);
        }
        assertThat(written.toString(StandardCharsets.UTF_8).lines().map(line -> JSON.readTree(line).path("n").asInt()))
                .containsExactlyInAnyOrderElementsOf(IntStream.rangeClosed(0, 200).boxed().toList());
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
