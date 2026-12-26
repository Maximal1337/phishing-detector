package phishdet.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.concurrent.CountDownLatch;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import phishdet.log.EventLog;

@Timeout(30)
class AppConfigTest {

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
