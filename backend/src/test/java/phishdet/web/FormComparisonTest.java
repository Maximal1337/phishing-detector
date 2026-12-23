package phishdet.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Executors;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;

import com.sun.management.ThreadMXBean;

import jakarta.servlet.http.HttpServletRequest;
import phishdet.account.FakeSignIn;
import phishdet.account.Role;
import phishdet.config.Env;
import phishdet.log.EventLog;
import phishdet.scan.ScanService;
import phishdet.testing.FakeDetector;
import phishdet.testing.RawHttp;
import phishdet.web.multipart.FormDataParser;
import phishdet.web.multipart.LimitedStream;
import phishdet.web.multipart.OptionsHeader;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The trial of Tomcat's form parser against the port of Werkzeug's, over HTTP on a real Tomcat: every case goes to
 * both, and the status, the error text and the SHA-256 of the scanned bytes are compared. Only this test can switch the
 * parser; the API has Tomcat's alone. With FORM_REPORT set to a folder, every answer is written there as JSON lines.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(FakeSignIn.class)
class FormComparisonTest {

    static final FakeDetector DETECTOR = start();
    static EventLog.Capture log;

    static FakeDetector start() {
        System.setProperty("sun.net.httpserver.nodelay", "true"); // or each of thousands of answers waits 40 ms for an ACK
        try {
            return new FakeDetector();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Tomcat's parser or, when {@code werkzeug} is set, the port, called as ScanController called it before. */
    static class EitherParser extends ScanForm {
        private static final FormDataParser PORT =
                new FormDataParser(ScanInput.MAX_TEXT_FIELD_BYTES, ScanInput.MAX_FORM_PARTS, true);
        private static final ThreadMXBean THREADS = (ThreadMXBean) ManagementFactory.getThreadMXBean();

        volatile boolean werkzeug;
        volatile long allocated;
        volatile long nanos;

        @Override
        public byte[] input(HttpServletRequest request) throws TooLarge, IOException {
            long bytes = THREADS.getCurrentThreadAllocatedBytes();
            long started = System.nanoTime();
            try {
                return werkzeug ? port(request) : super.input(request);
            } finally {
                nanos = System.nanoTime() - started;
                allocated = THREADS.getCurrentThreadAllocatedBytes() - bytes;
            }
        }

        private static byte[] port(HttpServletRequest request) throws TooLarge, IOException {
            var contentType = OptionsHeader.parse(request.getContentType());
            try {
                var stream = LimitedStream.getInputStream(request.getInputStream(), request.getContentLengthLong(),
                        RequestSizeLimitFilter.MAX_BODY_BYTES);
                var type = contentType.value().toLowerCase(Locale.ROOT);
                return ScanInput.multipartInput(PORT.parse(stream, type, contentType.options()));
            } catch (phishdet.web.multipart.TooLarge tooLarge) {
                boolean pastedText = tooLarge.reason() == phishdet.web.multipart.TooLarge.Reason.FIELD
                        && "text".equals(tooLarge.field());
                throw new TooLarge(pastedText ? Requests.TEXT_TOO_LARGE : Requests.UPLOAD_TOO_LARGE);
            }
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

        @Bean
        @Primary
        EitherParser eitherParser() {
            return new EitherParser();
        }
    }

    @LocalServerPort
    int port;

    @Autowired
    EitherParser parser;

    @BeforeAll
    static void capture() {
        log = EventLog.capture();
    }

    @AfterAll
    static void release() {
        log.close();
        DETECTOR.close();
    }

    /** What the client sees; {@code scanned} is the SHA-256 of the scanned bytes, null when nothing was scanned. */
    record Answer(int status, String error, String scanned) {
    }

    private Answer send(boolean werkzeug, String contentType, byte[] body, boolean contentLength) {
        return send(werkzeug, contentType, framed(body, contentLength), contentLength ? body.length : -1, false);
    }

    /** {@code framed} is the body as it goes over the wire; {@code length} the Content-Length header, -1 for chunked. */
    private Answer send(boolean werkzeug, String contentType, byte[] framed, long length, boolean endInput) {
        parser.werkzeug = werkzeug;
        var raw = new RawHttp(port);
        var request = new ByteArrayOutputStream();
        request.writeBytes(("POST /api/scan HTTP/1.1\r\n" + raw.host() + "\r\nCookie: " + FakeSignIn.cookieOf("anna@acme", Role.ANALYST)
                + (contentType == null ? "" : "\r\nContent-Type: " + contentType)
                + "\r\n" + (length < 0 ? "Transfer-Encoding: chunked" : "Content-Length: " + length) + "\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1));
        request.writeBytes(framed);
        var answer = raw.sendBytes(request.toByteArray(), endInput);
        var json = answer.body().length == 0 ? JsonMapper.shared().createObjectNode() : answer.json();
        return new Answer(answer.status(), json.path("error").asString(null), json.path("email_sha256").asString(null));
    }

    private static byte[] framed(byte[] body, boolean contentLength) {
        if (contentLength) {
            return body;
        }
        var out = new ByteArrayOutputStream();
        for (int from = 0; from < body.length; from += 8_000) { // chunks that match no buffer of either parser
            int count = Math.min(8_000, body.length - from);
            out.writeBytes(utf8(Integer.toHexString(count) + "\r\n"));
            out.write(body, from, count);
            out.writeBytes(utf8("\r\n"));
        }
        out.writeBytes(utf8("0\r\n\r\n"));
        return out.toByteArray();
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /** One line per case; both answers, and what the right one is when the case says it. */
    private static final class Report {
        private final String file;
        private final List<String> lines = new ArrayList<>();

        Report(String file) {
            this.file = file;
        }

        void add(Map<String, Object> line) {
            lines.add(JsonMapper.shared().writeValueAsString(line));
        }

        void write() throws IOException {
            var folder = System.getenv("FORM_REPORT");
            if (folder != null) {
                Files.write(Path.of(folder, file), lines);
            }
        }
    }

    private static Map<String, Object> line(String name, Answer werkzeug, Answer tomcat) {
        var line = new LinkedHashMap<String, Object>();
        line.put("name", name);
        line.put("same", werkzeug.equals(tomcat));
        line.put("werkzeug", werkzeug);
        line.put("tomcat", tomcat);
        return line;
    }

    private static void assertNoServerError() {
        assertThat(log.events("unhandled_error")).isEmpty();
    }

    // --- the 757 recorded cases ---------------------------------------------------------------------------------------

    @Test
    void theRecordedCases() throws IOException {
        JsonNode cases;
        try (var in = getClass().getResourceAsStream("/phishdet/web/multipart/werkzeug-cases.json")) {
            cases = JsonMapper.shared().readTree(in).path("cases");
        }
        assertThat(cases.size()).isEqualTo(757);
        var report = new Report("recorded.jsonl");
        int different = 0;
        for (var c : cases) {
            var body = new ByteArrayOutputStream();
            for (var piece : c.path("body")) {
                body.writeBytes(piece.has("b64") ? Base64.getDecoder().decode(piece.path("b64").asString())
                        : ClientForms.filled((char) piece.path("byte").asInt(), piece.path("times").asInt()));
            }
            var type = c.path("content_type").asString(null);
            boolean length = c.path("content_length").asBoolean();
            var werkzeug = send(true, type, body.toByteArray(), length);
            var tomcat = send(false, type, body.toByteArray(), length);
            var line = line(c.path("name").asString(), werkzeug, tomcat);
            line.put("outcome", c.path("outcome").asString());
            report.add(line);
            different += werkzeug.equals(tomcat) ? 0 : 1;
            assertThat(tomcat.status()).as(c.path("name").asString()).isIn(200, 400, 413);
        }
        report.write();
        assertNoServerError();
        assertThat(different).isEqualTo(168);
    }

    // --- the forms real clients send -------------------------------------------------------------------------------------

    @Test
    void theFormsClientsSend() throws IOException {
        var report = new Report("clients.jsonl");
        var wrong = new ArrayList<String>();
        for (var form : ClientForms.all()) {
            for (boolean length : List.of(true, false)) {
                var right = form.scanned() != null ? new Answer(200, null, ScanService.sha256Hex(form.scanned()))
                        : form.tooLarge() != null ? new Answer(413, form.tooLarge(), null)
                        : new Answer(400, ScanController.EMPTY_INPUT, null);
                var werkzeug = send(true, form.contentType(), form.body(), length);
                var tomcat = send(false, form.contentType(), form.body(), length);
                var name = form.name() + (length ? "" : ", chunked");
                var line = line(name, werkzeug, tomcat);
                line.put("werkzeug_right", werkzeug.equals(right));
                line.put("tomcat_right", tomcat.equals(right));
                if (form.body().length < 4_096) {
                    line.put("body", Base64.getEncoder().encodeToString(form.body()));
                }
                report.add(line);
                if (!tomcat.equals(right)) {
                    wrong.add(name);
                }
            }
        }
        report.write();
        assertNoServerError();
        // File names Tomcat takes for an encoded word or for no name at all, and a text's own charset, which isn't read.
        assertThat(wrong).allMatch(name -> name.contains("[=?UTF-8?B?***?=") || name.contains("[=?UTF-8?Q??=]")
                || name.contains("[ ]") || name.contains("that says so"));
    }

    // --- the edges of the readers' buffers -------------------------------------------------------------------------------

    private static final String B = "----WebKitFormBoundary7MA4YWxkTrZu0gWx";
    private static final String TYPE = "multipart/form-data; boundary=" + B;
    private static final String FILE = "--" + B + "\r\nContent-Disposition: form-data; name=\"email\"; filename=\"m.eml\"\r\n\r\n";
    private static final String TEXT = "--" + B + "\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\n";
    private static final String END = "\r\n--" + B + "--\r\n";

    private static byte[] form(String head, byte[] data, String end) {
        var out = new ByteArrayOutputStream();
        out.writeBytes(utf8(head));
        out.writeBytes(data);
        out.writeBytes(utf8(end));
        return out.toByteArray();
    }

    /** The port reads 64 KiB at a time: the closing boundary crosses the edge of a read, one byte further each time. */
    @Test
    void theClosingBoundaryAcrossTheEdgeOfARead() throws IOException {
        var report = new Report("edges.jsonl");
        for (var head : List.of(FILE, TEXT)) {
            for (int edge : List.of(65_536, 131_072)) {
                for (int start = edge - END.length() - 4; start <= edge + 4; start++) {
                    var data = ClientForms.filled('x', start - head.length());
                    var right = new Answer(200, null, ScanService.sha256Hex(data));
                    var werkzeug = send(true, TYPE, form(head, data, END), true);
                    var tomcat = send(false, TYPE, form(head, data, END), true);
                    var line = line((head.equals(FILE) ? "file" : "text") + ", the boundary starts at " + (start - edge)
                            + " from " + edge, werkzeug, tomcat);
                    line.put("length", data.length);
                    line.put("werkzeug_right", werkzeug.equals(right));
                    line.put("werkzeug_adds_cr", ScanService.sha256Hex(form("", data, "\r")).equals(werkzeug.scanned()));
                    line.put("tomcat_right", tomcat.equals(right));
                    report.add(line);
                    assertThat(tomcat).as(line.get("name").toString()).isEqualTo(right);
                }
            }
        }
        report.write();
    }

    /**
     * Tomcat's parser has a 4,096-byte buffer: every length over two turns of it, with data that looks like a boundary.
     * Thousands of requests, so not in every build.
     */
    @Test
    @EnabledIfEnvironmentVariable(named = "FORM_REPORT", matches = ".+")
    void everyFileLengthOverATurnOfTomcatsBuffer() {
        for (var filler : List.of("x", "\r", "\r\n--", "\r\n--" + B.substring(0, B.length() - 1))) {
            var source = utf8(filler.repeat(9_000 / filler.length() + 1));
            for (int length = 1; length <= 8_400; length++) {
                var data = Arrays.copyOf(source, length);
                var right = ScanInput.isBlank(data) ? new Answer(400, ScanController.EMPTY_INPUT, null)
                        : new Answer(200, null, ScanService.sha256Hex(data));
                assertThat(send(false, TYPE, form(FILE, data, END), true)).as("%d bytes of %s", length, filler).isEqualTo(right);
            }
        }
    }

    // --- three differences by design ------------------------------------------------------------------------------------

    @Test
    void tailsNamelessPartsAndBodiesCutShort() throws IOException {
        var report = new Report("named.jsonl");
        var hello = form(TEXT, utf8("hello"), END);
        for (int tail : List.of(100, 1_048_576, 3_145_728)) { // more than Tomcat swallows after the answer
            var body = Arrays.copyOf(hello, hello.length + tail);
            var what = tail + " bytes after the closing boundary";
            report.add(line("chunked, " + what, send(true, TYPE, body, false), send(false, TYPE, body, false)));
            if (body.length < 1_048_576) {
                report.add(line("Content-Length, " + what, send(true, TYPE, body, true), send(false, TYPE, body, true)));
            }
        }
        var broken = framed(hello, false);
        System.arraycopy(utf8("zz\r\n"), 0, broken, broken.length - 5, 4); // the last chunk's line isn't a size
        report.add(line("chunked, a broken last chunk after the whole form", send(true, TYPE, broken, -1, true),
                send(false, TYPE, broken, -1, true)));
        var nameless = "--" + B + "\r\nContent-Disposition: form-data\r\n\r\nx\r\n";
        var noDisposition = "--" + B + "\r\nContent-Type: text/plain\r\n\r\nx\r\n";
        var named = "--" + B + "\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\nx\r\n";
        for (int count : List.of(1, 9, 10, 11)) {
            for (var part : List.of(nameless, noDisposition, named)) {
                var body = form(part.repeat(count) + TEXT, utf8("hello"), END);
                var what = part.equals(named) ? " named parts" : part.equals(nameless) ? " parts without a name"
                        : " parts without Content-Disposition";
                report.add(line(count + what + " before the text", send(true, TYPE, body, true), send(false, TYPE, body, true)));
            }
        }
        for (var part : Map.of("text", hello, "file", form(FILE, ClientForms.MAIL, END)).entrySet()) {
            for (int missing : List.of(1, 100)) {
                report.add(line("the whole " + part.getKey() + " form, " + missing + " bytes short of its Content-Length",
                        send(true, TYPE, part.getValue(), part.getValue().length + missing, true),
                        send(false, TYPE, part.getValue(), part.getValue().length + missing, true)));
            }
            var cut = Arrays.copyOf(part.getValue(), part.getValue().length - END.length());
            report.add(line("half of the " + part.getKey() + " form, the rest never comes",
                    send(true, TYPE, cut, part.getValue().length, true), send(false, TYPE, cut, part.getValue().length, true)));
        }
        report.write();
        assertNoServerError();
    }

    // --- memory and time ------------------------------------------------------------------------------------------------

    /** Bytes the request's thread allocates while it reads one form, and how long that takes: the median of 41. */
    @Test
    @EnabledIfEnvironmentVariable(named = "FORM_REPORT", matches = ".+")
    void whatOneFormCosts() throws IOException {
        int around = FILE.length() + END.length();
        var largest = 1_048_575 - around;
        var forms = new LinkedHashMap<String, byte[]>();
        forms.put("a file, body of 1,048,575 bytes", form(FILE, ClientForms.filled('x', largest), END));
        forms.put("a text of 500,000 bytes, ASCII", form(TEXT, ClientForms.filled('y', 500_000), END));
        forms.put("a text of 500,000 bytes, Cyrillic", form(TEXT, utf8("я".repeat(250_000)), END));
        forms.put("a file of 40 KB", form(FILE, ClientForms.filled('x', 40_000), END));
        var tooLong = ClientForms.filled('y', 1_048_575 - TEXT.length() - END.length());
        forms.put("refused: a text that fills the body", form(TEXT, tooLong, END));
        var nameless = "--" + B + "\r\n\r\n\r\n\r\n";
        forms.put("refused or empty: nameless parts that fill the body",
                form(nameless.repeat(1_048_000 / nameless.length()), new byte[0], END));
        forms.put("the same with the shortest boundary", utf8("--b\r\n\r\n\r\n\r\n".repeat(1_048_000 / 13) + "--b--\r\n"));
        var almost = "\r\n--" + B.substring(0, B.length() - 1);
        forms.put("a file that is all but the boundary, again and again",
                form(FILE, utf8(almost.repeat(1_048_000 / almost.length())), END));
        var report = new Report("costs.jsonl");
        for (var form : forms.entrySet()) {
            var line = new LinkedHashMap<String, Object>();
            var type = form.getValue()[3] == '-' ? TYPE : "multipart/form-data; boundary=b";
            line.put("name", form.getKey());
            line.put("body", form.getValue().length);
            for (boolean werkzeug : List.of(true, false)) {
                for (int i = 0; i < 40; i++) { // compiled by then
                    send(werkzeug, type, form.getValue(), true);
                }
                var bytes = new long[41];
                var nanos = new long[41];
                Answer last = null;
                for (int i = 0; i < bytes.length; i++) {
                    last = send(werkzeug, type, form.getValue(), true);
                    bytes[i] = parser.allocated;
                    nanos[i] = parser.nanos;
                }
                Arrays.sort(bytes);
                Arrays.sort(nanos);
                line.put(werkzeug ? "werkzeug" : "tomcat", Map.of("status", last.status(), "allocated", bytes[20],
                        "most", bytes[40], "ms", Math.round(nanos[20] / 10_000.0) / 100.0));
            }
            report.add(line);
        }
        for (boolean werkzeug : List.of(true, false)) {
            var line = new LinkedHashMap<String, Object>();
            line.put("name", "heap that 16 of the largest files hold while the detector works, and after");
            line.put("parser", werkzeug ? "werkzeug" : "tomcat");
            long before = heap();
            try (var pool = Executors.newFixedThreadPool(16)) {
                for (int i = 0; i < 16; i++) { // "SLOW": the fake detector takes 3 s
                    pool.submit(() -> send(werkzeug, TYPE, form("SLOW", FILE, ClientForms.filled('x', largest - 4)), true));
                }
                Thread.sleep(2_000);
                line.put("held", heap() - before);
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
            line.put("after", heap() - before);
            report.add(line);
        }
        report.write();
    }

    private static byte[] form(String start, String head, byte[] data) {
        return form(head + start, data, END);
    }

    private static long heap() {
        System.gc();
        return ManagementFactory.getMemoryMXBean().getHeapMemoryUsage().getUsed();
    }
}
