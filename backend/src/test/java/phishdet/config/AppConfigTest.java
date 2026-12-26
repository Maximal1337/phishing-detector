package phishdet.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.jdbc.CannotGetJdbcConnectionException;

import phishdet.detector.DetectorClient;
import phishdet.log.EventLog;
import phishdet.testing.MemoryScanStore;

@Timeout(30)
class AppConfigTest {

    /** On a busy half of a processor one of the eight can take longer than the 3 s it may. */
    @Test
    void theConnectionsAreOpenedAgainAfterAFailure() throws InterruptedException {
        var calls = new AtomicInteger();
        var store = new MemoryScanStore() {
            @Override
            public void openConnections(int count) {
                if (calls.incrementAndGet() == 1) {
                    throw new CannotGetJdbcConnectionException("too slow");
                }
            }
        };
        try (var log = EventLog.capture()) {
            new AppConfig().warmUp(store, new DetectorClient("http://127.0.0.1:9")).join(); // nothing listens there
            assertThat(calls).hasValue(2);
            assertThat(log.events("connections_opened")).singleElement().satisfies(e -> assertThat(e).containsEntry("error", null));
        }
    }

    /** The start goes on after the limit, whatever the warm-up waits for, and an interruption doesn't end it either. */
    @Test
    void theStartWaitsForTheWarmUpButNotForLongerThanTheLimit() {
        var never = new CountDownLatch(1);
        var warmUp = Thread.ofPlatform().daemon().start(() -> {
            try {
                never.await();
            } catch (InterruptedException impossible) {
                throw new IllegalStateException(impossible);
            }
        });
        try (var log = EventLog.capture()) {
            AppConfig.waitFor(warmUp, Duration.ofMillis(50));
            assertThat(log.events("warm_up_unfinished")).hasSize(1);

            Thread.currentThread().interrupt();
            AppConfig.waitFor(warmUp, Duration.ofSeconds(20));
            assertThat(Thread.interrupted()).as("still marked, and cleared here").isTrue();

            never.countDown();
            AppConfig.waitFor(warmUp, Duration.ofSeconds(20));
            assertThat(warmUp.isAlive()).isFalse();
            assertThat(log.events("warm_up_unfinished")).hasSize(1);
        }
    }
}
