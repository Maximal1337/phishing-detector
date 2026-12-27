package phishdet.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.EOFException;
import java.io.IOException;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;

import org.apache.catalina.connector.ClientAbortException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.context.request.async.AsyncRequestNotUsableException;

import jakarta.servlet.ServletException;
import phishdet.log.EventLog;

/** The byte rules of the input, the history limit, scanned_at, request ids and the origin check, as pure functions. */
class WebUnitTest {

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void blankIsAsciiWhitespaceOnly() {
        assertThat(ScanInput.isBlank(new byte[0])).isTrue();
        assertThat(ScanInput.isBlank(new byte[] {' ', '\t', '\r', '\n', 0x0b, 0x0c})).isTrue();
        assertThat(ScanInput.isBlank(utf8(" "))).isFalse(); // a no-break space is not ASCII whitespace
        assertThat(ScanInput.isBlank(new byte[] {0x1c})).isFalse(); // a control character is text
        assertThat(ScanInput.isBlank(utf8(" x "))).isFalse();
    }

    @Test
    void urlencodedFields() {
        assertThat(ScanInput.urlencodedField(utf8("text=a+b%20c"), "text")).contains("a b c");
        assertThat(ScanInput.urlencodedField(utf8("x=1&text=first&text=second"), "text")).contains("first");
        assertThat(ScanInput.urlencodedField(utf8("text"), "text")).contains(""); // a name without "=" is blank
        assertThat(ScanInput.urlencodedField(utf8("&&text=x&"), "text")).contains("x");
        assertThat(ScanInput.urlencodedField(utf8("te%78t=x"), "text")).contains("x"); // names are unquoted too
        assertThat(ScanInput.urlencodedField(utf8("text=%zz%4"), "text")).contains("%zz%4"); // not escapes: kept
        assertThat(ScanInput.urlencodedField(utf8("text=%C3%A9"), "text")).contains("é");
        assertThat(ScanInput.urlencodedField(utf8("text=%FF%C3+%e2%82"), "text")).contains("\ufffd\ufffd \ufffd"); // not UTF-8
        assertThat(ScanInput.urlencodedField(utf8("text=é%41"), "text")).contains("éA"); // raw non-ASCII is kept
        assertThat(ScanInput.urlencodedField(new byte[] {'t', 'e', 'x', 't', '=', (byte) 0xff}, "text")).isEmpty(); // body not UTF-8
        assertThat(ScanInput.urlencodedField(utf8("text=%c3%A9%4é%41%"), "text")).contains("é%4éA%"); // either case of hex
        assertThat(ScanInput.urlencodedField(utf8("text=http%3a%2f%2Fa.test%3f"), "text")).contains("http://a.test?");
        assertThat(ScanInput.urlencodedField(utf8("text=%2B%25%34%31"), "text")).contains("+%41"); // decoded once
        assertThat(ScanInput.urlencodedField(utf8("other=1"), "text")).isEmpty();
        assertThat(ScanInput.urlencodedField(utf8("a=1=2&text=x=y"), "text")).contains("x=y"); // the first '=' splits
        assertThat(ScanInput.urlencodedField(utf8("text&text=b"), "text")).contains("");
        assertThat(ScanInput.urlencodedField(utf8("=x&text=y"), "")).contains("x"); // an empty name is a name
        assertThat(ScanInput.urlencodedField(utf8("tex+t=a&tex%74=b"), "text")).contains("b"); // '+' is a space
        assertThat(ScanInput.urlencodedField(utf8("text=a"), "tex")).isEmpty();
    }

    @Test
    // The pairs are walked once: searching each pair's '=' past its end would take minutes here. A separate thread, so
    // the test fails at 10 s instead of waiting for a loop that never checks for interrupts.
    @Timeout(value = 10, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void manyShortPairsGiveTheSameFirstValue() { // a 1 MiB body of "a&"
        var pairs = "a&".repeat(524_288 - 16);
        assertThat(ScanInput.urlencodedField(utf8(pairs + "text=last&text=later"), "text")).contains("last");
        assertThat(ScanInput.urlencodedField(utf8(pairs + "te%78t=escaped"), "text")).contains("escaped");
        assertThat(ScanInput.urlencodedField(utf8("a&".repeat(524_288)), "text")).isEmpty();
        assertThat(ScanInput.urlencodedField(utf8("a".repeat(1_048_576)), "text")).isEmpty(); // one pair, no '='
    }

    @ParameterizedTest
    @CsvSource(nullValues = "null", value = {"null,20", "0,20", "-3,1", "abc,20", "7,7", "500,100", "+7,7", "007,7",
            "' 7',20", "7_0,20", "٣,20", "99999999999999999999,100", "-99999999999999999999,1", "'',20"})
    void theHistoryLimit(String given, int expected) {
        assertThat(ScanController.limit(given)).isEqualTo(expected);
    }

    @Test
    void scannedAtHasMicrosecondsOnlyWhenThereAreAny() {
        assertThat(ScanController.isoformat(OffsetDateTime.of(2026, 12, 18, 10, 1, 2, 345_678_000, ZoneOffset.UTC)))
                .isEqualTo("2026-12-18T10:01:02.345678+00:00");
        assertThat(ScanController.isoformat(OffsetDateTime.of(2026, 12, 18, 10, 1, 2, 0, ZoneOffset.UTC)))
                .isEqualTo("2026-12-18T10:01:02+00:00");
        assertThat(ScanController.isoformat(OffsetDateTime.of(2026, 12, 18, 12, 1, 2, 5_000, ZoneOffset.ofHours(2))))
                .isEqualTo("2026-12-18T10:01:02.000005+00:00");
    }

    @Test
    void newRequestIdsDifferAlsoBetweenThreads() throws Exception {
        var ids = ConcurrentHashMap.<String>newKeySet();
        try (var threads = Executors.newVirtualThreadPerTaskExecutor()) { // each request has a thread of its own
            for (int i = 0; i < 10_000; i++) {
                threads.submit(() -> {
                    ids.add(RequestContextFilter.requestId(null));
                    ids.add(RequestContextFilter.requestId("bad id!"));
                });
            }
        }
        assertThat(ids).hasSize(20_000).allMatch(id -> id.matches("[0-9a-f]{32}"));
    }

    @Test
    void requestIdsAreKeptOnlyWhenValid() {
        assertThat(RequestContextFilter.requestId("abc.DEF_1-2")).isEqualTo("abc.DEF_1-2");
        assertThat(RequestContextFilter.requestId("a".repeat(64))).hasSize(64);
        for (var invalid : new String[] {null, "", "bad id!", "a".repeat(65), "ünïcode"}) {
            assertThat(RequestContextFilter.requestId(invalid)).matches("[0-9a-f]{32}");
        }
    }

    @Test
    void theMimetypeIsTheContentTypeWithoutItsParameters() {
        var request = new MockHttpServletRequest();
        assertThat(Requests.mimetype(request)).isEmpty();
        for (var given : List.of("application/json", " Application/JSON\t; charset=utf-8; x=\"a;b\"", "application/json;")) {
            request.setContentType(given);
            assertThat(Requests.mimetype(request)).as(given).isEqualTo("application/json");
        }
        request.setContentType("; application/json");
        assertThat(Requests.mimetype(request)).isEmpty();
    }

    /** An answer nobody is left to read is no error; a broken connection to the detector or the database is one. */
    @Test
    void onlyAClientThatIsGoneGetsNoErrorLine() throws Exception {
        var reset = new SocketException("Connection reset by peer");
        for (var gone : List.of(new ClientAbortException(reset), new AsyncRequestNotUsableException("flush failed", reset),
                new IllegalStateException("can't write", new RuntimeException(new AsyncRequestNotUsableException("flush failed"))))) {
            assertThat(errorLines(gone)).as("%s", gone).isEmpty();
        }
        for (var error : List.of(new IllegalStateException("bug"), new IOException("Broken pipe", reset), new EOFException(), reset,
                new ServletException(reset), new ClientDisconnected(reset))) {
            assertThat(errorLines(error)).as("%s", error).hasSize(2);
        }
    }

    /** The lines both places write that see an unhandled exception: the handler of the controllers' errors, and the filter. */
    private static List<Object> errorLines(Exception error) throws Exception {
        try (var log = EventLog.capture()) {
            var answer = new ApiErrors().unhandled(error, new MockHttpServletRequest());
            var response = new MockHttpServletResponse();
            new RequestContextFilter().doFilterInternal(new MockHttpServletRequest(), response, (request, answered) -> {
                switch (error) {
                    case IOException e -> throw e;
                    case ServletException e -> throw e;
                    case RuntimeException e -> throw e;
                    default -> throw new AssertionError(error);
                }
            });
            assertThat(log.events("request")).hasSize(1); // the request itself is logged either way
            var lines = log.events("unhandled_error");
            assertThat(answer == null).isEqualTo(lines.isEmpty());
            assertThat(response.getStatus()).isEqualTo(lines.isEmpty() ? 200 : 500);
            return lines.stream().map(line -> line.get("error")).toList();
        }
    }

    @Test
    void crossSiteWritesAreRecognised() {
        assertThat(OriginCheckFilter.crossSite(request("POST", null, null, "api:8000"))).isFalse();
        assertThat(OriginCheckFilter.crossSite(request("POST", "cross-site", null, "api:8000"))).isTrue();
        assertThat(OriginCheckFilter.crossSite(request("POST", "same-site", null, "api:8000"))).isTrue();
        assertThat(OriginCheckFilter.crossSite(request("POST", "same-origin", null, "api:8000"))).isFalse();
        assertThat(OriginCheckFilter.crossSite(request("POST", "none", null, "api:8000"))).isFalse();
        assertThat(OriginCheckFilter.crossSite(request("POST", null, "http://api:8000", "api:8000"))).isFalse();
        assertThat(OriginCheckFilter.crossSite(request("POST", null, "http://evil.example.test", "api:8000"))).isTrue();
        assertThat(OriginCheckFilter.crossSite(request("POST", null, "null", "api:8000"))).isTrue();
        assertThat(OriginCheckFilter.crossSite(request("POST", null, "http://localhost", "localhost:80"))).isFalse();
        assertThat(OriginCheckFilter.crossSite(request("POST", null, "https://app.example", "app.example"))).isFalse();
    }

    private static MockHttpServletRequest request(String method, String site, String origin, String host) {
        var request = new MockHttpServletRequest(method, "/api/scan");
        if (site != null) {
            request.addHeader("Sec-Fetch-Site", site);
        }
        if (origin != null) {
            request.addHeader("Origin", origin);
        }
        request.addHeader("Host", host);
        return request;
    }
}
