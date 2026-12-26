package phishdet.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;

import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServletRequest;
import phishdet.account.FakeSignIn;
import phishdet.account.Role;
import phishdet.config.Env;
import phishdet.detector.DetectorClient;
import phishdet.testing.FakeDetector;
import phishdet.testing.Http;
import phishdet.testing.RawHttp;
import phishdet.testing.RawHttp.Body;
import phishdet.testing.RawHttp.Framing;

/** Many clients at once, over HTTP on a real Tomcat: slow ones stop nobody else, and what bounds them. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(FakeSignIn.class)
@Timeout(120)
class ManyAtOnceHttpTest {

    static final FakeDetector DETECTOR = start();
    /** Whether the threads that served requests were virtual. */
    static final Set<Boolean> VIRTUAL = ConcurrentHashMap.newKeySet();
    /** The bytes of the answer to /unread that the kernel has taken so far. */
    static final AtomicInteger TAKEN = new AtomicInteger();

    static FakeDetector start() {
        try {
            return new FakeDetector();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @TestConfiguration
    static class Config {
        @Bean
        @Primary
        Env testEnv() {
            var values = new HashMap<>(FakeSignIn.SETTINGS);
            values.put("DETECTOR_URL", DETECTOR.url());
            return new Env(values);
        }

        @Bean
        Filter threads() {
            return (request, response, chain) -> {
                VIRTUAL.add(Thread.currentThread().isVirtual());
                if (((HttpServletRequest) request).getRequestURI().equals("/unread")) {
                    for (int i = 0; i < 200; i++) {
                        response.getOutputStream().write(new byte[10_000]);
                        TAKEN.addAndGet(10_000);
                    }
                }
                chain.doFilter(request, response);
            };
        }

        /** The detector's time limits have their own tests (DetectorClientTest); here a test decides when it answers. */
        @Bean
        @Primary
        DetectorClient patientDetectorClient() {
            var limit = Duration.ofMinutes(5);
            return new DetectorClient(DETECTOR.url(), limit, limit, limit, limit);
        }
    }

    @LocalServerPort
    int port;

    @Autowired
    ScanController controller;

    @AfterAll
    static void close() {
        DETECTOR.release.countDown();
        DETECTOR.close();
    }

    private static final String URLENCODED = "application/x-www-form-urlencoded";
    private static final String TEXT = "text=hello";
    private static final String MULTIPART = "multipart/form-data; boundary=x";
    private static final String FORM = "--x\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\nhello\r\n--x--\r\n";

    private static final Map<String, String> COOKIES = new ConcurrentHashMap<>();

    /** One token for each person: a new one would name somebody new (its sub is random). */
    private static String cookie(String login) {
        return COOKIES.computeIfAbsent(login, anybody -> FakeSignIn.cookieOf(anybody + "@acme", Role.ANALYST));
    }

    private int scan(String login, String text) {
        return new Http(port, cookie(login)).post("/api/scan", ("text=" + text).getBytes(StandardCharsets.UTF_8), URLENCODED, Map.of())
                .status();
    }

    /** A scan of this person of which only the head has been sent. */
    private Socket openScan(String login) throws IOException {
        return begin(login, URLENCODED, "Content-Length: " + TEXT.length());
    }

    private Socket begin(String login, String type, String framing) throws IOException {
        return new RawHttp(port).begin("POST /api/scan HTTP/1.1\r\n" + new RawHttp(port).host() + "\r\nCookie: " + cookie(login)
                + "\r\nContent-Type: " + type + "\r\n" + framing + "\r\nExpect: 100-continue");
    }

    private static void closeAll(List<Socket> sockets) throws IOException {
        for (var socket : sockets) {
            socket.close();
        }
    }

    /** Twice: the places and the turns must have come back, after an answer and after a client that went away. */
    @Test
    void aPersonHasSixteenOpenScansAndNobodyElseNoticesTheRefusals() throws Exception {
        for (int round = 0; round < 2; round++) {
            var open = new ArrayList<Socket>();
            try {
                for (int i = 0; i < 16; i++) {
                    open.add(openScan("anna"));
                }
                openScansAre(16); // the first of them waits for its body, the others for their turn
                var refused = new RawHttp(port).answerBeforeBody("POST", "/api/scan", Map.of("Cookie", cookie("anna"),
                        "Content-Type", URLENCODED), Body.repeat("text=", 'x', 1000), Framing.CONTENT_LENGTH);
                assertThat(refused.status()).isEqualTo(429);
                assertThat(refused.json().toString()).isEqualTo("{\"error\":\"too many scans at once; wait for one to finish\"}");
                assertThat(new Http(port, cookie("anna")).get("/api/history").status()).as("only scans are counted").isEqualTo(200);
                assertThat(scan("ben", "hello")).as("a colleague's").isEqualTo(200);

                open.removeLast().close();
                for (var socket : open) {
                    socket.getOutputStream().write(TEXT.getBytes(StandardCharsets.UTF_8));
                }
                for (var socket : open) { // none of the sixteen was refused
                    assertThat(RawHttp.answer(socket).status()).isEqualTo(200);
                }
            } finally {
                closeAll(open);
            }
            openScansAre(0);
            assertThat(controller.open.counts()).as("nobody is remembered").isEmpty();
        }
    }

    @Test
    void aPersonsScansReadTheirBodiesOneAfterTheOther() throws Exception {
        for (var how : List.of("answered", "gone", "too large", "empty")) {
            var length = how.equals("too large") ? RequestSizeLimitFilter.MAX_BODY_BYTES + 1 : TEXT.length();
            var sockets = new ArrayList<Socket>();
            try {
                var first = begin("anna", URLENCODED, "Transfer-Encoding: chunked"); // its size shows only at the end
                sockets.add(first);
                openScansAre(1);
                var second = begin("anna", MULTIPART, "Content-Length: " + FORM.length()); // the other kind of form waits too
                sockets.add(second);
                second.getOutputStream().write(FORM.getBytes(StandardCharsets.UTF_8)); // whole, but it isn't its turn
                assertThat(scan("ben", "hello")).as("a colleague's scan, meanwhile").isEqualTo(200);
                Thread.sleep(500);
                assertThat(second.getInputStream().available()).as("no answer yet").isZero();
                switch (how) {
                    case "gone" -> first.close();
                    case "empty" -> first.getOutputStream().write("0\r\n\r\n".getBytes(StandardCharsets.UTF_8));
                    default -> first.getOutputStream().write((Integer.toHexString(length) + "\r\ntext=" + "x".repeat(length - 5)
                            + "\r\n0\r\n\r\n").getBytes(StandardCharsets.UTF_8));
                }
                second.setSoTimeout(10_000); // less than the 15 s after which a silent client is given up
                assertThat(RawHttp.answer(second).status()).as("after the first is %s", how).isEqualTo(200);
                if (!how.equals("gone")) {
                    assertThat(RawHttp.answer(first).status()).isEqualTo(Map.of("answered", 200, "too large", 413, "empty", 400).get(how));
                }
            } finally {
                closeAll(sockets);
            }
            openScansAre(0);
        }
    }

    @Test
    void aScanThatWaitsTooLongForItsTurnIsRefusedAndGivesItsPlaceBack() throws Exception {
        var usual = controller.open.patience;
        controller.open.patience = Duration.ofMillis(300);
        try (var first = openScan("anna")) {
            openScansAre(1);
            for (int i = 0; i < 2; i++) { // the second time too: the refused one didn't pass on a turn it never had
                var refused = new RawHttp(port).answerBeforeBody("POST", "/api/scan", Map.of("Cookie", cookie("anna"),
                        "Content-Type", URLENCODED), Body.repeat("text=", 'x', 1000), Framing.CONTENT_LENGTH);
                assertThat(refused.status()).isEqualTo(429);
                assertThat(refused.json().toString()).isEqualTo("{\"error\":\"too many scans at once; wait for one to finish\"}");
                openScansAre(1);
            }
            first.getOutputStream().write(TEXT.getBytes(StandardCharsets.UTF_8));
            assertThat(RawHttp.answer(first).status()).as("the first kept its turn").isEqualTo(200);
            assertThat(scan("anna", "hello")).as("the turn is free again").isEqualTo(200);
        } finally {
            controller.open.patience = usual;
        }
        openScansAre(0);
    }

    private void openScansAre(int count) throws InterruptedException {
        long end = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (controller.open.counts().values().stream().mapToInt(Integer::intValue).sum() != count) {
            assertThat(System.nanoTime()).as("%s, not %d", controller.open.counts(), count).isLessThan(end);
            Thread.sleep(5);
        }
    }

    @Test
    void theKernelKeepsLittleOfAnAnswerThatNobodyReads() throws Exception {
        try (var socket = new Socket()) {
            socket.setReceiveBufferSize(2304);
            socket.connect(new InetSocketAddress("127.0.0.1", port));
            socket.getOutputStream().write("GET /unread HTTP/1.1\r\nHost: x\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            for (int before = -1; before != TAKEN.get() || before == 0;) { // until a second passes without a byte
                before = TAKEN.get();
                Thread.sleep(1_000);
            }
            assertThat(TAKEN.get()).isLessThan(150_000);
        }
    }

    /** Neither the connections of nobody nor sixteen people whose forms don't come take a thread or a place from anybody. */
    @Test
    void slowClientsStopNobody() throws Exception {
        var slow = new ArrayList<Socket>();
        try {
            for (int i = 0; i < 24; i++) { // nobody's: the 401 comes at once, then Tomcat waits for the body to drop it
                var socket = new Socket("127.0.0.1", port);
                slow.add(socket);
                socket.setSoTimeout(20_000);
                socket.getOutputStream().write(("POST /api/scan HTTP/1.1\r\n" + new RawHttp(port).host() + "\r\nContent-Type: "
                        + URLENCODED + "\r\nContent-Length: 1000\r\n\r\nt").getBytes(StandardCharsets.UTF_8));
                assertThat(RawHttp.answer(socket).status()).isEqualTo(401);
            }
            for (int i = 0; i < 16; i++) { // as many people as scans may work at once
                slow.add(openScan("slow" + i));
            }
            openScansAre(16);
            long started = System.nanoTime();
            assertThat(new Http(port, "").get("/healthz", Map.of()).status()).isEqualTo(200);
            assertThat(scan("ben", "hello")).isEqualTo(200);
            assertThat(Duration.ofNanos(System.nanoTime() - started)).as("before the slow ones time out, after 15 s")
                    .isLessThan(Duration.ofSeconds(10));
            assertThat(VIRTUAL).as("every request had a virtual thread").containsExactly(true);
        } finally {
            closeAll(slow);
        }
        openScansAre(0);
    }

    @Test
    void sixteenScansWorkAtOnceAndTheRestAndTheHistoryWait() throws Exception {
        try (var clients = Executors.newVirtualThreadPerTaskExecutor()) {
            var scans = new ArrayList<Future<Integer>>();
            Future<Integer> history;
            try {
                for (int i = 0; i < 24; i++) {
                    var login = i % 2 == 0 ? "anna" : "ben";
                    var text = "HOLD " + i;
                    scans.add(clients.submit(() -> scan(login, text)));
                }
                long end = System.nanoTime() + Duration.ofSeconds(20).toNanos(); // the clients give up after 30 s
                while (DETECTOR.held.get() < 16) {
                    assertThat(System.nanoTime()).as("sixteen at work").isLessThan(end);
                    Thread.sleep(10);
                }
                history = clients.submit(() -> new Http(port, cookie("ben")).get("/api/history").status());
                Thread.sleep(1_000);
                assertThat(DETECTOR.held.get()).as("not one more").isEqualTo(16);
                openScansAre(24); // a scan counts as its person's until it is answered
                assertThat(history.isDone()).as("the history waits for a place too").isFalse();
                assertThat(new Http(port, "").get("/healthz", Map.of()).status()).isEqualTo(200);
            } finally {
                DETECTOR.release.countDown();
            }
            for (var scan : scans) {
                assertThat(scan.get()).isEqualTo(200);
            }
            assertThat(history.get()).isEqualTo(200);
        }
    }
}
