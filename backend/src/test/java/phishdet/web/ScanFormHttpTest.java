package phishdet.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;

import jakarta.servlet.ServletContext;
import phishdet.account.FakeSignIn;
import phishdet.account.Role;
import phishdet.config.Env;
import phishdet.detector.DetectorClient;
import phishdet.log.EventLog;
import phishdet.scan.ScanService;
import phishdet.testing.FakeDetector;
import phishdet.testing.Http;
import phishdet.testing.Http.Part;
import phishdet.testing.RawHttp;
import phishdet.testing.RawHttp.Body;
import phishdet.testing.RawHttp.Framing;

/**
 * Multipart forms read by Tomcat, over HTTP on a real one: only POST /api/scan's form is read, a form that can't be read
 * is an empty one and never a 5xx, no part reaches the disk, and what the settings in application.yml are there for.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(FakeSignIn.class)
class ScanFormHttpTest {

    static final FakeDetector DETECTOR = start();
    static EventLog.Capture log;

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
            values.putAll(Map.of("DETECTOR_URL", DETECTOR.url(), "APP_VERSION", "abc123"));
            return new Env(values);
        }

        /** The detector's time limits have their own tests (DetectorClientTest); a slow machine must not reach them here. */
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
    ServletContext servlet;

    @BeforeAll
    static void capture() {
        log = EventLog.capture();
    }

    @AfterAll
    static void release() {
        log.close();
        DETECTOR.close();
    }

    private static final String TYPE = "multipart/form-data; boundary=x";
    private static final byte[] HELLO = utf8("hello");

    private static String cookie() {
        return FakeSignIn.cookieOf("anna@acme", Role.ANALYST);
    }

    private Http.Response scan(String type, byte[] body) {
        return new Http(port, cookie()).post("/api/scan", body, type, Map.of());
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] form(Part... parts) {
        return Http.multipartBody(List.of(parts), "x");
    }

    private static byte[] emailForm(byte[] file) {
        return form(new Part("email", file, "big.eml"));
    }

    /** The largest file there may be in emailForm. */
    private static byte[] largestFile() {
        return ClientForms.filled('x', RequestSizeLimitFilter.MAX_BODY_BYTES - 1 - emailForm(new byte[0]).length);
    }

    private static void assertScanned(Http.Response response, byte[] scanned) {
        assertThat(response.status()).isEqualTo(200);
        assertThat(response.json().path("email_sha256").asString()).isEqualTo(ScanService.sha256Hex(scanned));
    }

    // --- the forms of real clients ---------------------------------------------------------------------------------------

    /** Chrome, Firefox, curl, Python's requests and .NET, with a Content-Length and chunked. */
    @Test
    void theFormsClientsSend() {
        for (var form : ClientForms.all()) {
            for (var framing : Framing.values()) {
                var headers = Map.of("Cookie", cookie(), "Content-Type", form.contentType());
                var answer = new RawHttp(port).send("POST", "/api/scan", headers, Body.of(form.body()), framing);
                var name = form.name() + ", " + framing;
                if (form.scanned() != null) {
                    assertThat(answer.status()).as(name).isEqualTo(200);
                    assertThat(answer.json().path("email_sha256").asString()).as(name).isEqualTo(ScanService.sha256Hex(form.scanned()));
                } else {
                    assertThat(answer.status()).as(name).isEqualTo(form.tooLarge() == null ? 400 : 413);
                    assertThat(answer.json().path("error").asString()).as(name)
                            .isEqualTo(form.tooLarge() == null ? ScanController.EMPTY_INPUT : form.tooLarge());
                }
            }
        }
        assertThat(log.events("unhandled_error")).isEmpty();
    }

    // --- whose body is read ---------------------------------------------------------------------------------------------

    /** The whole answer comes before the first byte of the body: nothing but a signed-in person's scan reads a form. */
    @Test
    void aForeignFormIsAnsweredBeforeItsBody() {
        record Case(String path, Map<String, String> headers, int status) {
        }
        var signedIn = Map.of("Cookie", cookie());
        var otherSite = Map.of("Cookie", cookie(), "Sec-Fetch-Site", "cross-site");
        var cases = List.of(new Case("/api/scan", Map.of(), 401), new Case("/api/scan", otherSite, 403),
                new Case("/api/session", Map.of(), 415), new Case("/api/session", signedIn, 415),
                new Case("/api/session", otherSite, 403),
                new Case("/healthz", Map.of(), 405), new Case("/healthz", signedIn, 405),
                new Case("/nope", Map.of(), 404), new Case("/nope", signedIn, 404), new Case("/api/nope", signedIn, 404),
                new Case("/error", Map.of(), 404), new Case("/api/history?limit=5", signedIn, 405));
        for (var c : cases) {
            var headers = new LinkedHashMap<>(c.headers());
            headers.put("Content-Type", TYPE);
            for (var framing : Framing.values()) {
                var body = Body.repeat("--x\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\n", 'z', 900_000);
                var answer = new RawHttp(port).answerBeforeBody("POST", c.path(), headers, body, framing);
                assertThat(answer.status()).as("%s %s %s", c.path(), c.headers().keySet(), framing).isEqualTo(c.status());
            }
        }
    }

    // --- forms that can't be read ----------------------------------------------------------------------------------------

    /**
     * Tomcat throws IOException, ServletException, NullPointerException or IllegalArgumentException (a broken encoded word)
     * here. All are the same 400.
     */
    @Test
    void aFormTomcatCantReadIsAnEmptyOne() {
        var file = "Content-Disposition: form-data; name=\"email\"; filename=\"m.eml\"";
        var bodies = new LinkedHashMap<String, String>();
        bodies.put("no boundary in it", "hello");
        bodies.put("nothing", "");
        bodies.put("no closing boundary", "--x\r\n" + file + "\r\n\r\nhello");
        bodies.put("headers that never end", "--x\r\n" + file);
        bodies.put("a header line that ends with CR alone", "--x\r\n" + file + "\r\n folded\r\r\n\r\nhello\r\n--x--\r\n");
        bodies.put("no blank line", "--x\r\n\r\n" + file + "\r\nhello\r\n--x--\r\n");
        bodies.put("LF line ends", "--x\n" + file + "\n\nhello\n--x--\n");
        bodies.put("a nested form without a boundary", "--x\r\n" + file + "\r\nContent-Type: multipart/mixed\r\n\r\nhello\r\n--x--\r\n");
        bodies.put("a nested form with another boundary",
                "--x\r\n" + file + "\r\nContent-Type: multipart/mixed; boundary=long\r\n\r\nhello\r\n--x--\r\n");
        bodies.put("a zero byte in the file name", "--x\r\n" + file.replace("m.eml", "m\0.eml") + "\r\n\r\nhello\r\n--x--\r\n");
        bodies.put("a broken encoded word as the file name",
                "--x\r\n" + file.replace("m.eml", "=?UTF-8?B?***?=") + "\r\n\r\nhello\r\n--x--\r\n");
        bodies.put("a broken encoded word as a field's name",
                "--x\r\n" + file.replace("email", "=?UTF-8?B?***?=") + "\r\n\r\nhello\r\n--x--\r\n");
        bodies.put("a broken filename*", "--x\r\n" + file + "; filename*=utf-8''%zz\r\n\r\nhello\r\n--x--\r\n");
        bodies.forEach((name, body) -> assertEmpty(name, scan(TYPE, utf8(body))));
        var good = form(new Part("text", HELLO, null));
        for (var type : List.of("multipart/form-data", "multipart/form-data; boundary=", "multipart/form-data; boundary=\"\"",
                "multipart/form-data; boundary=y", "multipart/form-data; boundary=" + "b".repeat(5_000))) {
            assertEmpty(type, scan(type, good));
        }
        assertThat(log.events("unhandled_error")).isEmpty();
        assertScanned(scan(TYPE, good), HELLO);
    }

    /**
     * After a whole part, a broken boundary line, or none, ends the form: what came before it is scanned, what follows is
     * lost. A form that breaks off within a part is an empty one.
     */
    @Test
    void aFormThatBreaksOffAfterAPartIsScannedUpToThere() {
        var text = "--x\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\nhello\r\n--x";
        var file = "\r\nContent-Disposition: form-data; name=\"email\"; filename=\"m.eml\"\r\n\r\nmail";
        assertScanned(scan(TYPE, utf8(text + file + "\r\n--x--\r\n")), utf8("mail")); // whole: the file wins
        for (var rest : List.of(" " + file + "\r\n--x--\r\n", "JUNK" + file + "\r\n--x--\r\n", "", "-")) {
            assertScanned(scan(TYPE, utf8(text + rest)), HELLO);
        }
        assertEmpty("within the second part's headers", scan(TYPE, utf8(text + file.substring(0, 40))));
        assertEmpty("within the second part's data", scan(TYPE, utf8(text + file)));
        assertThat(log.events("unhandled_error")).isEmpty();
    }

    @Test
    void anotherMultipartTypeIsNoForm() {
        for (var type : List.of("multipart/mixed; boundary=x", "multipart/form-data-x; boundary=x")) {
            assertEmpty(type, scan(type, form(new Part("text", HELLO, null))));
        }
    }

    private static void assertEmpty(String name, Http.Response response) {
        assertThat(response.status()).as(name).isEqualTo(400);
        assertThat(response.json().path("error").asString()).as(name).isEqualTo(ScanController.EMPTY_INPUT);
    }

    // --- the settings ------------------------------------------------------------------------------------------------------

    /** The folder for parts can't be written, and the largest file is still scanned: nothing goes to disk. */
    @Test
    void noPartIsEverWrittenToDisk() {
        var folder = (File) servlet.getAttribute(ServletContext.TEMPDIR);
        assertThat(folder).isEmptyDirectory();
        assertThat(folder.setWritable(false)).isTrue();
        try {
            assertThat(java.nio.file.Files.isWritable(folder.toPath())).as("the test must not run as root").isFalse();
            var file = largestFile();
            assertScanned(scan(TYPE, emailForm(file)), file);
            var text = ClientForms.filled('y', ScanInput.MAX_TEXT_FIELD_BYTES);
            assertScanned(scan(TYPE, form(new Part("text", text, null))), text);
        } finally {
            assertThat(folder.setWritable(true)).isTrue();
        }
        assertThat(folder).isEmptyDirectory();
    }

    @Test
    void tenPartsAreReadAndElevenAreRefused() {
        var parts = new ArrayList<Part>();
        for (int i = 0; i < 9; i++) {
            parts.add(new Part("p" + i, HELLO, i % 2 == 0 ? null : "a.txt"));
        }
        parts.add(new Part("text", HELLO, null));
        assertScanned(scan(TYPE, Http.multipartBody(parts, "x")), HELLO);
        parts.add(new Part("one more", HELLO, null));
        var refused = scan(TYPE, Http.multipartBody(parts, "x"));
        assertThat(refused.status()).isEqualTo(413);
        assertThat(refused.json().path("error").asString()).isEqualTo(Requests.UPLOAD_TOO_LARGE);
    }

    /**
     * What a limit doesn't count: parts without a name among the ten parts and in the 500,000 bytes of text (they do count
     * in the body's 1 MiB, and their headers in the 8 KB), and a chunked body's bytes after the closing boundary.
     */
    @Test
    void namelessPartsAndATailAreSkipped() {
        var form = "--x\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\nhello\r\n--x--\r\n";
        for (var headers : List.of("Content-Disposition: form-data", "Content-Type: text/plain")) {
            assertScanned(scan(TYPE, utf8(("--x\r\n" + headers + "\r\n\r\nignored\r\n").repeat(20) + form)), HELLO);
        }
        var nameless = "--x\r\nContent-Disposition: form-data";
        assertScanned(scan(TYPE, utf8(nameless + "\r\n\r\n" + "y".repeat(ScanInput.MAX_TEXT_FIELD_BYTES + 1) + "\r\n" + form)), HELLO);
        assertThat(scan(TYPE, utf8(nameless + "; a=\"" + "y".repeat(9_000) + "\"\r\n\r\n\r\n" + form)).status()).isEqualTo(413);
        for (long length : List.of(form.length() + 100L, RawHttp.MIB + 1)) {
            var answer = new RawHttp(port).send("POST", "/api/scan", Map.of("Cookie", cookie(), "Content-Type", TYPE),
                    Body.repeat(form, 'z', length), Framing.CHUNKED);
            assertThat(answer.status()).as("%d bytes", length).isEqualTo(200);
            assertThat(answer.json().path("email_sha256").asString()).isEqualTo(ScanService.sha256Hex(HELLO));
        }
    }

    /** Tomcat's default of 512 bytes for a part's headers would refuse these names as too large. */
    @Test
    void aLongFileNameIsNotTooLarge() {
        for (var letter : List.of("я", "漢")) {
            assertScanned(scan(TYPE, form(new Part("email", HELLO, letter.repeat(255)))), HELLO);
        }
        assertThat(scan(TYPE, form(new Part("email", HELLO, "a".repeat(9_000)))).status()).isEqualTo(413);
    }

    /** Of the names that look like an encoded word of a mail header, only broken base64 is refused (see above). */
    @Test
    void oddFileNames() {
        var text = new Part("text", utf8("the text"), null);
        for (var name : List.of("=?nope?B?0YI=?=", "=?UTF-8?Q?=ZZ?=")) {
            assertScanned(scan(TYPE, form(new Part("email", HELLO, name), text)), HELLO);
        }
        for (var blank : List.of(" ", "   ", "\t \t")) { // no file chosen
            assertScanned(scan(TYPE, form(new Part("email", HELLO, blank), text)), utf8("the text"));
        }
    }

    @Test
    void theFirstEmailFileDecides() {
        var mail = utf8("From: a@example.com\r\n\r\nx");
        var named = new Part("email", mail, "m.eml");
        var unnamed = new Part("email", mail, "");
        var text = new Part("text", HELLO, null);
        assertScanned(scan(TYPE, form(text, named)), mail);
        assertScanned(scan(TYPE, form(unnamed, named, text)), HELLO); // no file chosen, whatever comes later
        assertScanned(scan(TYPE, form(text, new Part("text", mail, null))), HELLO);
        // An "email" that is no file, and a "text" that is one.
        assertScanned(scan(TYPE, form(new Part("email", mail, null), new Part("text", mail, "t.txt"), text)), HELLO);
        assertEmpty("an empty file wins over the text", scan(TYPE, form(new Part("email", new byte[0], "m.eml"), text)));
        var broken = new byte[] {'c', 'a', 'f', (byte) 0xe9, ' ', (byte) 0xff};
        assertScanned(scan(TYPE, form(new Part("text", broken, null))), utf8("caf\ufffd \ufffd"));
        assertScanned(scan(TYPE, form(new Part("email", broken, "m.eml"))), broken);
    }

    /** Tomcat reads a part's headers in the request's charset, in UTF-16 too if it is told so; ScanForm always says UTF-8. */
    @Test
    void theRequestsCharsetChangesNothing() {
        for (var charset : List.of("utf-16", "iso-8859-1", "nope")) {
            assertScanned(scan(TYPE + "; charset=" + charset, form(new Part("text", utf8("Grüße"), null))), utf8("Grüße"));
        }
    }

    @Test
    void anotherLargeFieldIsRefusedTooWithTheUploadsMessage() {
        var large = ClientForms.filled('y', ScanInput.MAX_TEXT_FIELD_BYTES + 1);
        for (var name : List.of("text", "other")) {
            var refused = scan(TYPE, form(new Part("email", HELLO, "m.eml"), new Part(name, large, null)));
            assertThat(refused.status()).isEqualTo(413);
            assertThat(refused.json().path("error").asString())
                    .isEqualTo(name.equals("text") ? Requests.TEXT_TOO_LARGE : Requests.UPLOAD_TOO_LARGE);
        }
    }

    /**
     * Different files from sixteen people (one person's are read one after the other), all being read at once: every answer
     * belongs to its own form. Four rounds: with one buffer for all of them, about three rounds in four have a wrong answer.
     */
    @Test
    void sixteenOfTheLargestFormsAtOnce() {
        var heads = new ArrayList<String>();
        for (int i = 0; i < 16; i++) { // cookie() makes a new person each time
            heads.add("POST /api/scan HTTP/1.1\r\n" + new RawHttp(port).host() + "\r\nCookie: " + cookie() + "\r\nContent-Type: " + TYPE);
        }
        int length = largestFile().length;
        for (int round = 0; round < 4; round++) {
            var files = new ArrayList<byte[]>();
            for (int i = 0; i < 16; i++) {
                files.add(ClientForms.filled((char) ('a' + round + i), length));
            }
            var answers = new RawHttp(port).sendTogether(heads, files.stream().map(ScanFormHttpTest::emailForm).toList());
            for (int i = 0; i < 16; i++) {
                assertThat(answers.get(i).status()).as("%s", log.events("detector_unavailable")).isEqualTo(200);
                assertThat(answers.get(i).json().path("email_sha256").asString()).as("round %d, form %d", round, i)
                        .isEqualTo(ScanService.sha256Hex(files.get(i)));
            }
        }
    }

    /** A form that ends early leaves the rest of the body unread; the connection's next request must not see it. */
    @Test
    void aTailAfterTheFormIsNotTheNextRequest() {
        var raw = new RawHttp(port);
        var out = new ByteArrayOutputStream();
        var form = form(new Part("text", HELLO, null));
        var tail = "GET /healthz HTTP/1.1\r\nHost: tail\r\n\r\n";
        for (int i = 0; i < 2; i++) {
            out.writeBytes(utf8("POST /api/scan HTTP/1.1\r\n" + raw.host() + "\r\nCookie: " + cookie() + "\r\nContent-Type: " + TYPE
                    + "\r\n" + (i == 1 ? "Connection: close\r\n" : "") + "Content-Length: " + (form.length + tail.length()) + "\r\n\r\n"));
            out.writeBytes(form);
            out.writeBytes(utf8(tail));
        }
        var answers = raw.sendForAll(out.toByteArray());
        assertThat(answers.split("HTTP/1\\.1 ", -1)).hasSize(3); // nothing, the first answer, the second
        assertThat(answers.split(ScanService.sha256Hex(HELLO), -1)).as("both forms were scanned").hasSizeGreaterThanOrEqualTo(3);
    }
}
