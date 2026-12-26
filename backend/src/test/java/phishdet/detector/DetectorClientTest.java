package phishdet.detector;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpServer;

import phishdet.config.AppConfig;
import phishdet.detector.DetectorClient.HistoryFact;
import phishdet.log.EventLog;
import phishdet.testing.Emails;
import phishdet.testing.FakeDetector;
import phishdet.testing.MemoryScanStore;
import phishdet.testing.StuckServer;

/** The detector client against the JDK's HTTP server: answers, the failure mapping and the timeouts. */
class DetectorClientTest {

    private FakeDetector detector;

    @BeforeEach
    void start() throws IOException {
        detector = new FakeDetector();
    }

    @AfterEach
    void stop() {
        detector.close();
    }

    private DetectorClient client(Duration analysis, Duration quick) {
        return new DetectorClient(detector.url(), DetectorClient.CONNECT_TIMEOUT, analysis, quick, quick);
    }

    @Test
    void analysisAndVerdictPassTheJsonThroughAndTrackTheVersion() {
        var client = client(Duration.ofSeconds(2), Duration.ofSeconds(2));
        var analysis = client.analyze(Emails.shop("flag"), "rid");
        assertThat(analysis.rulesVersion()).isEqualTo("aaaaaaaaaaaa");
        assertThat(analysis.staticPart().path("sender_domain").asString()).isEqualTo(Emails.SHOP);
        var result = client.verdict(analysis.rulesVersion(), analysis.staticPart(), HistoryFact.ok(2), "rid");
        assertThat(result.path("raised_from").isNull()).isTrue(); // nulls are kept
        assertThat(FakeDetector.ids(result)).contains("history.domain_flagged");
        assertThat(detector.facts.getFirst().toString()).isEqualTo("{\"status\":\"ok\",\"trusted_flags\":2}");
        assertThat(client.tracker().known()).isEqualTo("aaaaaaaaaaaa");
        assertThat(detector.versions.get()).isZero(); // never asked: every answer carries the version
    }

    @Test
    void theVersionIsFetchedOnceWhenFirstNeeded() {
        var client = client(Duration.ofSeconds(2), Duration.ofSeconds(2));
        assertThat(client.tracker().known()).isNull();
        assertThat(client.tracker().current("rid")).isEqualTo("aaaaaaaaaaaa");
        assertThat(client.tracker().current("rid")).isEqualTo("aaaaaaaaaaaa");
        assertThat(detector.versions.get()).isEqualTo(1);
    }

    /** Otherwise the first request asks for it, on a JVM that has never called anything and within 2 s. */
    @Test
    void theWarmUpAtStartFetchesTheVersionForTheRequests() throws InterruptedException {
        var client = client(Duration.ofSeconds(2), Duration.ofSeconds(2));
        new AppConfig().warmUp(new MemoryScanStore(), client).join(Duration.ofSeconds(30));
        assertThat(client.tracker().known()).isEqualTo("aaaaaaaaaaaa");
        assertThat(detector.analyses.get()).as("one made-up mail").isEqualTo(1);
        assertThat(detector.facts).as("and its verdict").hasSize(1);
    }

    @Test
    void scansThatWaitForTheFirstFetchDoNotFetchAgain() throws InterruptedException {
        var fetches = new AtomicInteger();
        var tracker = new RulesVersionTracker(requestId -> {
            fetches.incrementAndGet();
            try {
                Thread.sleep(200); // a slow detector
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return "aaaaaaaaaaaa";
        });
        var scans = new ArrayList<Thread>();
        for (int i = 0; i < 4; i++) {
            scans.add(Thread.ofPlatform().start(() -> tracker.current("rid")));
        }
        for (var scan : scans) {
            scan.join();
        }
        assertThat(fetches.get()).isEqualTo(1);
    }

    @Test
    void historyFactsAreSentInTheEnvelope() {
        var client = client(Duration.ofSeconds(2), Duration.ofSeconds(2));
        var analysis = client.analyze(Emails.plain("Hello.\n"), "rid");
        client.verdict(analysis.rulesVersion(), analysis.staticPart(), HistoryFact.unavailable(), "rid");
        assertThat(detector.facts.getFirst().toString()).isEqualTo("{\"status\":\"unavailable\"}");
        assertThatThrownBy(() -> client.verdict(analysis.rulesVersion(), analysis.staticPart(), HistoryFact.skipped(), "rid"))
                .isInstanceOfSatisfying(DetectorException.Unavailable.class, u -> {
                    assertThat(u.reason()).isEqualTo("status");
                    assertThat(u.error()).isEqualTo("history_required"); // a bug guard: skipped for a checked email
                });
    }

    @Test
    void aMismatchCarriesTheCurrentVersion() {
        var client = client(Duration.ofSeconds(2), Duration.ofSeconds(2));
        var analysis = client.analyze(Emails.plain("Hello.\n"), "rid");
        detector.rulesVersion = "bbbbbbbbbbbb";
        try (var log = EventLog.capture()) {
            assertThatThrownBy(() -> client.verdict(analysis.rulesVersion(), analysis.staticPart(), HistoryFact.ok(0), "rid"))
                    .isInstanceOfSatisfying(DetectorException.RulesVersionMismatch.class,
                            m -> assertThat(m.current()).isEqualTo("bbbbbbbbbbbb"));
            assertThat(client.tracker().known()).isEqualTo("bbbbbbbbbbbb");
            assertThat(log.events("rules_version_changed")).hasSize(1);
        }
    }

    @Test
    void anUnreadableStaticPartIsBadStatic() {
        var client = client(Duration.ofSeconds(2), Duration.ofSeconds(2));
        var staticPart = FakeDetector.staticPart(new byte[0], "");
        staticPart.remove("notes");
        assertThatThrownBy(() -> client.verdict("aaaaaaaaaaaa", staticPart, HistoryFact.skipped(), "rid"))
                .isInstanceOf(DetectorException.BadStatic.class);
    }

    @Test
    void aFailureInTheRulesIsAnalysisFailed() {
        assertThatThrownBy(() -> client(Duration.ofSeconds(2), Duration.ofSeconds(2)).analyze(Emails.plain("FAIL-RULES\n"), "rid"))
                .isInstanceOfSatisfying(DetectorException.AnalysisFailed.class, f -> assertThat(f.errorClass()).isEqualTo("ValueError"));
    }

    @Test
    void aSlowAnswerIsATimeout() {
        detector.slowMillis = 1500;
        var started = System.nanoTime();
        assertThatThrownBy(() -> client(Duration.ofMillis(500), Duration.ofMillis(500)).analyze(Emails.plain("SLOW\n"), "rid"))
                .isInstanceOfSatisfying(DetectorException.Unavailable.class, u -> assertThat(u.reason()).isEqualTo("timeout"));
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofMillis(1400)); // not waited out
    }

    /** The head came in time, the body doesn't: Spring's error for that looks like a broken connection. */
    @Test
    void anAnswerThatStopsHalfwayIsATimeout() throws IOException {
        var limit = Duration.ofMillis(1500);
        try (var server = new StuckServer(StuckServer.Behaviour.BYTE_BY_BYTE)) {
            var client = new DetectorClient(server.url(), limit, limit, limit, limit);
            assertThatThrownBy(() -> client.analyze(Emails.plain("Hello.\n"), "rid"))
                    .isInstanceOfSatisfying(DetectorException.Unavailable.class, u -> assertThat(u.reason()).isEqualTo("timeout"));
        }
    }

    @Test
    void aConnectionClosedWithoutAnAnswerIsAReset() {
        assertThatThrownBy(() -> client(Duration.ofSeconds(2), Duration.ofSeconds(2)).analyze(Emails.plain("RESET\n"), "rid"))
                .isInstanceOfSatisfying(DetectorException.Unavailable.class, u -> assertThat(u.reason()).isEqualTo("reset"));
    }

    @Test
    void aRefusedConnectionIsConnect() throws IOException {
        int port;
        try (var socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            port = socket.getLocalPort(); // free again once closed: nothing listens there
        }
        var client = new DetectorClient("http://127.0.0.1:" + port);
        assertThatThrownBy(() -> client.analyze(Emails.plain("Hello.\n"), "rid"))
                .isInstanceOfSatisfying(DetectorException.Unavailable.class, u -> assertThat(u.reason()).isEqualTo("connect"));
        assertThatThrownBy(() -> client.tracker().current("rid")).isInstanceOf(DetectorException.Unavailable.class);
    }

    @Test
    void anyOtherErrorStatusMakesTheDetectorUnavailable() throws IOException {
        var server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            byte[] body = "<html>bad gateway</html>".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(502, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        try {
            var client = new DetectorClient("http://127.0.0.1:" + server.getAddress().getPort());
            assertThatThrownBy(() -> client.analyze(Emails.plain("Hello.\n"), "rid"))
                    .isInstanceOfSatisfying(DetectorException.Unavailable.class, u -> {
                        assertThat(u.reason()).isEqualTo("status");
                        assertThat(u.error()).isEqualTo("HTTP502");
                    });
        } finally {
            server.stop(0);
        }
    }

    @Test
    void theClientSpeaksHttp11() {
        // The JDK client's default is HTTP/2, which on http:// asks for an h2c upgrade with an Upgrade header.
        client(Duration.ofSeconds(2), Duration.ofSeconds(2)).analyze(Emails.plain("Hello.\n"), "rid");
        assertThat(detector.analyses.get()).isEqualTo(1);
        assertThat(detector.upgrades.get()).isZero();
    }
}
