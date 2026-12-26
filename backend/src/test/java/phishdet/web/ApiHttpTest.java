package phishdet.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.web.filter.FormContentFilter;

import phishdet.account.FakeSignIn;
import phishdet.account.Role;
import phishdet.config.Env;
import phishdet.log.EventLog;
import phishdet.scan.ScanService;
import phishdet.testing.Emails;
import phishdet.testing.FakeDetector;
import phishdet.testing.Http;
import phishdet.testing.Http.Part;
import phishdet.testing.Http.Response;
import phishdet.testing.RawHttp;
import phishdet.testing.RawHttp.Body;
import phishdet.testing.RawHttp.Framing;

/**
 * The API over HTTP on a real Tomcat, with the fake detector, a fake Cognito, the memory store and no cache: auth, headers, request ids,
 * errors, input paths, size limits and log lines (the contract cases that need no compose stack). The contract suite
 * repeats the public part against the Spring Boot image in compose.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(FakeSignIn.class)
class ApiHttpTest {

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
    }

    @LocalServerPort
    int port;

    @Autowired
    ApplicationContext context;

    @BeforeAll
    static void capture() {
        log = EventLog.capture();
    }

    @AfterAll
    static void release() {
        log.close();
        DETECTOR.close();
    }

    private Http http() {
        return new Http(port, cookie());
    }

    /** Signed in as anna@acme, an analyst, just now. */
    private static String cookie() {
        return FakeSignIn.cookieOf("anna@acme", Role.ANALYST);
    }

    private RawHttp raw() {
        return new RawHttp(port);
    }

    private static void assertSecurityHeaders(Response response) {
        RequestContextFilter.SECURITY_HEADERS.forEach((name, value) -> assertThat(response.header(name)).as(name).isEqualTo(value));
        assertThat(response.header("X-Request-Id")).as("X-Request-Id on %d", response.status()).isNotBlank();
    }

    private static void assertJsonError(Response response, int status) {
        assertThat(response.status()).isEqualTo(status);
        assertThat(response.header("Content-Type")).startsWith("application/json");
        assertThat(response.json().propertyNames()).containsExactly("error");
        assertSecurityHeaders(response);
    }

    @Test
    void readsTheHistoryAndAsksTheDetectorWhileItStarts() throws InterruptedException {
        assertThat(NotConfiguredHttpTest.errorsOfTheWarmUp(log)).containsExactly(null, null);
        assertThat(log.events("keys_fetched")).singleElement().satisfies(e -> assertThat(e).containsEntry("error", null));
    }

    // --- health -----------------------------------------------------------------------------------------------------

    // test_healthz_needs_no_auth_and_no_database
    @ParameterizedTest
    @ValueSource(strings = {"/healthz", "/readyz"})
    void aHealthCheckIsExactlyStatusOkWithoutAuth(String path) {
        var response = http().get(path, Map.of());
        assertThat(response.status()).isEqualTo(200);
        assertThat(response.text()).isEqualTo("{\"status\":\"ok\"}");
        assertThat(response.header("Content-Type")).startsWith("application/json");
        assertSecurityHeaders(response);
        var head = http().send("HEAD", path, null, Map.of());
        assertThat(head.status()).isEqualTo(200);
        assertThat(head.body()).isEmpty();
        assertJsonError(http().send("POST", path, new byte[0], Map.of()), 405);
    }

    // test_successful_health_checks_are_not_logged
    @Test
    void successfulHealthChecksAreNotLogged() {
        var id = "health-check-1";
        http().get("/healthz", Map.of("X-Request-Id", id));
        http().get("/readyz", Map.of("X-Request-Id", id));
        http().get("/no/such/path", Map.of("X-Request-Id", id));
        assertThat(log.events("request")).filteredOn(e -> id.equals(e.get("request_id"))).extracting(e -> e.get("path"))
                .containsExactly("/no/such/path");
    }

    // --- auth ---------------------------------------------------------------------------------------------------------

    @Test
    void everythingUnderApiNeedsAPersonAndNothingElseDoes() {
        for (var path : List.of("/api/version", "/api/history", "/api/session", "/api/no/such/path", "/api", "/api/%76ersion")) {
            var response = http().get(path, Map.of());
            assertJsonError(response, 401);
            assertThat(response.json().path("error").asString()).isEqualTo("authentication required");
            assertThat(response.header("WWW-Authenticate")).as("no password box of the browser's own").isNull();
            assertThat(response.header("Set-Cookie")).as("nothing to clear").isNull();
        }
        var scan = http().send("POST", "/api/scan", "text=hello".getBytes(StandardCharsets.UTF_8), Map.of("Content-Type", FORM));
        assertThat(scan.status()).isEqualTo(401);
        for (var path : List.of("/no/such/path", "/static/app.js", "/error", "/healthz/", "/apis")) {
            assertJsonError(http().get(path, Map.of()), 404);
        }
        for (var path : List.of("//api/version", "/api;a=1/version")) {
            assertThat(raw().send("GET", path, Map.of(), Body.of(new byte[0]), Framing.CONTENT_LENGTH).status()).as(path).isEqualTo(400);
        }
    }

    @Test
    void unknownPathsAre404AndWrongMethods405() {
        assertJsonError(http().get("/no/such/path"), 404);
        assertJsonError(http().get("/api/no/such/path"), 404);
        assertJsonError(http().get("/static/app.js"), 404); // the old UI's files are gone
        assertJsonError(http().get("/assets/missing.js"), 404);
        for (var method : List.of("GET", "POST", "DELETE", "OPTIONS")) { // /error is only the container's error page
            var error = http().send(method, "/error", new byte[0], Map.of("Cookie", cookie()));
            assertJsonError(error, 404);
            assertThat(error.json().path("error").asString()).isEqualTo("not found");
        }
        for (var request : List.of(List.of("GET", "/api/scan"), List.of("DELETE", "/api/history"), List.of("PUT", "/api/version"))) {
            var response = http().send(request.get(0), request.get(1), new byte[0], Map.of("Cookie", cookie()));
            assertJsonError(response, 405);
            assertThat(response.header("Allow")).isNotBlank();
        }
    }

    @Test
    void traceIs405BeforeAuth() { // Tomcat refuses TRACE before any filter runs, so before auth
        for (var headers : List.of(Map.<String, String>of(), Map.of("Cookie", cookie()))) {
            var answer = raw().send("TRACE", "/api/version", headers, Body.of(new byte[0]), Framing.CONTENT_LENGTH);
            assertJsonError(answer, 405, "method not allowed");
        }
    }

    // test_version_is_behind_auth
    @Test
    void versionHasTheAppAndRulesVersions() {
        var body = http().get("/api/version").json();
        assertThat(body.propertyNames()).containsExactly("version", "rules_version");
        assertThat(body.path("version").asString()).isEqualTo("abc123");
        assertThat(body.path("rules_version").asString()).isEqualTo(DETECTOR.rulesVersion);
    }

    // --- request ids ----------------------------------------------------------------------------------------------------

    @Test
    void requestIdsAreEchoedOnlyWhenValid() {
        assertThat(http().get("/api/version", Map.of("Cookie", cookie(), "X-Request-Id", "abc.DEF_1-2"))
                .header("X-Request-Id")).isEqualTo("abc.DEF_1-2");
        assertThat(http().get("/api/version", Map.of("Cookie", cookie(), "X-Request-Id", "bad id!"))
                .header("X-Request-Id")).matches("[0-9a-f]{32}");
        assertThat(http().get("/api/version").header("X-Request-Id")).matches("[0-9a-f]{32}");
    }

    // --- scans --------------------------------------------------------------------------------------------------------

    // test_scan_returns_the_result_and_records_only_the_allowed_columns, test_request_log_line_has_no_email_content
    @Test
    void aScanAnswersWithTheResultAndLogsOnlyIdsAndCounts() {
        var raw = Emails.make("Bank <alerts@examp1ebank.test>", "Unusual sign-in", List.of(),
                "Verify your account within 24 hours: http://203.0.113.5/x\n");
        var response = http().scanFile(raw);
        assertThat(response.status()).isEqualTo(200);
        assertThat(response.header("Content-Type")).startsWith("application/json");
        var body = response.json();
        assertThat(body.propertyNames()).containsExactlyInAnyOrder("input_type", "verdict", "score", "indicators", "notes",
                "sender_domain", "email_sha256", "history_status", "raised_from", "raise_reason", "cached");
        assertThat(body.path("cached").asBoolean()).isFalse();
        var line = log.events("request").stream().filter(e -> response.header("X-Request-Id").equals(e.get("request_id")))
                .findFirst().orElseThrow();
        assertThat(line).containsEntry("path", "/api/scan").containsEntry("method", "POST").containsEntry("status", 200)
                .containsEntry("verdict", "phishing").containsEntry("cache_hit", false).containsKeys("duration_ms", "score");
        var all = log.lines().toString();
        for (var phrase : List.of("unusual sign-in", "Unusual sign-in", "examp1ebank", "203.0.113", "Subject")) {
            assertThat(all).doesNotContain(phrase);
        }
    }

    // test_pasted_text_and_empty_input
    @Test
    void pastedTextUrlencodedTextAndEmptyInput() {
        var urlencoded = http().post("/api/scan", "text=Verify+your+account+now%3A+http%3A%2F%2F192.0.2.1%2Flogin".getBytes(StandardCharsets.UTF_8),
                "application/x-www-form-urlencoded", Map.of());
        assertThat(urlencoded.json().path("input_type").asString()).isEqualTo("body_only");
        assertThat(FakeDetector.ids(urlencoded.json())).contains("links.ip_host");
        for (var blank : List.of("", " ", " \t\r\n\u000b\u000c")) {
            var response = http().scanText(blank);
            assertJsonError(response, 400);
            assertThat(response.json().path("error").asString()).isEqualTo(ScanController.EMPTY_INPUT);
            assertJsonError(http().post("/api/scan", ("text=" + java.net.URLEncoder.encode(blank, StandardCharsets.UTF_8))
                    .getBytes(StandardCharsets.UTF_8), "application/x-www-form-urlencoded", Map.of()), 400);
        }
        assertJsonError(http().post("/api/scan", "{\"text\": \"hello\"}".getBytes(StandardCharsets.UTF_8), "application/json", Map.of()), 400);
        assertJsonError(http().post("/api/scan", new byte[0], "text/plain", Map.of()), 400);
    }

    @Test
    void aFileWithANameWinsOverTextAndAFilePartWithoutOneIsIgnored() {
        var text = "hello from the text field".getBytes(StandardCharsets.UTF_8);
        var ignored = http().multipart(List.of(new Part("email", "From: a@example.com\r\n\r\nx".getBytes(StandardCharsets.UTF_8), null),
                new Part("text", text, null)), Map.of());
        assertThat(ignored.json().path("email_sha256").asString()).isEqualTo(phishdet.scan.ScanService.sha256Hex(text));
        assertJsonError(http().multipart(List.of(new Part("email", new byte[0], "empty.eml"), new Part("text", text, null)), Map.of()), 400);
        // An empty file name means that no file was chosen: the text is used.
        var notChosen = http().multipart(List.of(new Part("email", "x".getBytes(StandardCharsets.UTF_8), ""), new Part("text", text, null)),
                Map.of());
        assertThat(notChosen.json().path("email_sha256").asString()).isEqualTo(ScanService.sha256Hex(text));
    }

    @Test
    void anUnreadableMultipartBodyIsAnEmptyForm() {
        var response = http().post("/api/scan", "--x\r\nnot a part".getBytes(StandardCharsets.UTF_8),
                "multipart/form-data; boundary=x", Map.of());
        assertJsonError(response, 400);
        assertThat(response.json().path("error").asString()).isEqualTo(ScanController.EMPTY_INPUT);
    }

    /** Lines must end with CRLF; a part without a Content-Disposition is skipped, and odd bytes in a header don't matter. */
    @Test
    void multipartBodiesAreReadByTomcat() {
        var text = "Grüße,\r\nbitte bestätigen Sie Ihr Konto.\r\n";
        var crlf = http().scanText(text);
        assertThat(crlf.status()).isEqualTo(200);
        assertThat(crlf.json().path("email_sha256").asString()).isEqualTo(ScanService.sha256Hex(text.getBytes(StandardCharsets.UTF_8)));
        var type = "multipart/form-data; boundary=x";
        for (var lineEnd : List.of("\n", "\r")) {
            var body = TEXT_FORM.replace("\r\n", lineEnd).getBytes(StandardCharsets.UTF_8);
            var response = http().post("/api/scan", body, type, Map.of());
            assertJsonError(response, 400);
            assertThat(response.json().path("error").asString()).isEqualTo(ScanController.EMPTY_INPUT);
        }
        var noDisposition = "--x\r\nContent-Type: text/plain\r\n\r\nignored\r\n" + TEXT_FORM;
        var notUtf8 = TEXT_FORM.replace("name=\"text\"", "name=\"text\"; x=\"\u00ff\"").getBytes(StandardCharsets.ISO_8859_1);
        for (var body : List.of(noDisposition.getBytes(StandardCharsets.UTF_8), notUtf8)) {
            var response = http().post("/api/scan", body, type, Map.of());
            assertThat(response.json().path("email_sha256").asString()).isEqualTo(ScanService.sha256Hex("hello".getBytes(StandardCharsets.UTF_8)));
        }
    }

    // --- size limits (as measured on the Flask app) --------------------------------------------------------------------

    private static final String BOUNDARY = "B".repeat(32);
    private static final String MULTIPART = "multipart/form-data; boundary=" + BOUNDARY;
    private static final String FORM = "application/x-www-form-urlencoded";

    /** A multipart body of exactly {@code total} bytes: one file part, filled with "x". */
    private static byte[] multipartOfSize(int total) {
        var head = ("--" + BOUNDARY + "\r\nContent-Disposition: form-data; name=\"email\"; filename=\"big.eml\"\r\n\r\n").getBytes(StandardCharsets.UTF_8);
        var tail = ("\r\n--" + BOUNDARY + "--\r\n").getBytes(StandardCharsets.UTF_8);
        var prefix = "From: a@example.com\r\nSubject: size\r\n\r\n".getBytes(StandardCharsets.UTF_8);
        var body = new byte[total];
        java.util.Arrays.fill(body, (byte) 'x');
        System.arraycopy(head, 0, body, 0, head.length);
        System.arraycopy(prefix, 0, body, head.length, prefix.length);
        System.arraycopy(tail, 0, body, total - tail.length, tail.length);
        return body;
    }

    /** An urlencoded body of exactly {@code length} bytes: "text=" and then "z". */
    private static Body urlencoded(long length) {
        return Body.repeat("text=", 'z', length);
    }

    private static Map<String, String> authAnd(String contentType) {
        return Map.of("Cookie", cookie(), "Content-Type", contentType);
    }

    // test_upload_over_1_mb_is_refused
    @Test
    void multipartBodiesOf1MiBAndMoreAre413() {
        assertThat(http().post("/api/scan", multipartOfSize(1_048_575), MULTIPART, Map.of()).status()).isEqualTo(200);
        for (var size : List.of(1_048_576, 1_048_577, 2 * 1024 * 1024)) {
            var response = http().post("/api/scan", multipartOfSize(size), MULTIPART, Map.of());
            assertJsonError(response, 413);
            assertThat(response.json().path("error").asString()).isEqualTo(Requests.UPLOAD_TOO_LARGE);
        }
    }

    @Test
    void aMultipartTextFieldOver500000BytesIs413() {
        assertThat(http().scanText("é".repeat(250_000)).status()).isEqualTo(200);
        var response = http().scanText("y".repeat(500_001));
        assertJsonError(response, 413);
        assertThat(response.json().path("error").asString()).isEqualTo(Requests.TEXT_TOO_LARGE);
    }

    @Test
    void urlencodedBodiesHaveOnlyThe1MiBLimit() {
        for (var size : List.of(500_000, 500_001, 1_048_576)) {
            var body = ("text=" + "z".repeat(size - 5)).getBytes(StandardCharsets.UTF_8);
            assertThat(http().post("/api/scan", body, "application/x-www-form-urlencoded", Map.of()).status()).as("%d", size).isEqualTo(200);
        }
        var over = ("text=" + "z".repeat(1_048_577 - 5)).getBytes(StandardCharsets.UTF_8);
        assertJsonError(http().post("/api/scan", over, "application/x-www-form-urlencoded", Map.of()), 413);
    }

    @Test
    void chunkedMultipartBodiesHaveTheSameLimits() { // no Content-Length: refused while the body is read
        assertThat(raw().send("POST", "/api/scan", authAnd(MULTIPART), Body.of(multipartOfSize(1_048_575)), Framing.CHUNKED)
                .status()).isEqualTo(200);
        for (var size : List.of(1_048_576, 2 * 1024 * 1024)) {
            var refused = raw().send("POST", "/api/scan", authAnd(MULTIPART), Body.of(multipartOfSize(size)), Framing.CHUNKED);
            assertThat(refused.status()).as("%d", size).isEqualTo(413);
            assertThat(refused.json().path("error").asString()).isEqualTo(Requests.UPLOAD_TOO_LARGE);
        }
        var boundary = "BOUNDARY0123456789";
        var type = "multipart/form-data; boundary=" + boundary;
        var text = Http.multipartBody(List.of(new Part("text", "y".repeat(500_000).getBytes(StandardCharsets.UTF_8), null)), boundary);
        assertThat(raw().send("POST", "/api/scan", authAnd(type), Body.of(text), Framing.CHUNKED).status()).isEqualTo(200);
        var tooLong = Http.multipartBody(List.of(new Part("text", "y".repeat(500_001).getBytes(StandardCharsets.UTF_8), null)), boundary);
        var refused = raw().send("POST", "/api/scan", authAnd(type), Body.of(tooLong), Framing.CHUNKED);
        assertThat(refused.status()).isEqualTo(413);
        assertThat(refused.json().path("error").asString()).isEqualTo(Requests.TEXT_TOO_LARGE);
    }

    /** Refused whole, not cut to its first 1,048,576 bytes and scanned. */
    @Test
    void aChunkedUrlencodedBodyOver1MiBIsRefused() {
        for (int length : List.of(1_048_575, 1_048_576)) {
            var whole = raw().send("POST", "/api/scan", authAnd(FORM), urlencoded(length), Framing.CHUNKED);
            assertThat(whole.status()).as("%d", length).isEqualTo(200);
            assertThat(whole.json().path("email_sha256").asString())
                    .isEqualTo(ScanService.sha256Hex("z".repeat(length - 5).getBytes(StandardCharsets.UTF_8)));
        }
        for (var length : List.of(RawHttp.MIB + 1, 2 * RawHttp.MIB, 64 * RawHttp.MIB)) {
            var refused = raw().send("POST", "/api/scan", authAnd(FORM), urlencoded(length), Framing.CHUNKED);
            assertThat(refused.status()).as("%d", length).isEqualTo(413);
            assertThat(refused.json().path("error").asString()).isEqualTo(Requests.UPLOAD_TOO_LARGE);
            assertThat(http().get("/healthz", Map.of()).status()).isEqualTo(200); // still up
        }
        // No Content-Type: no form, so empty input, as on Flask.
        var untyped = raw().send("POST", "/api/scan", Map.of("Cookie", cookie()), urlencoded(100), Framing.CHUNKED);
        assertThat(untyped.status()).isEqualTo(400);
        assertThat(untyped.json().path("error").asString()).isEqualTo(ScanController.EMPTY_INPUT);
    }

    /** The Flask app reads a body only in POST /api/scan: a large body elsewhere gets 404 or 405, never 413; so here. */
    @Test
    void theSizeCheckIsOnlyOnPostApiScan() {
        record Case(String method, String path, int status) {
        }
        // A multipart body is not parsed there either (only ScanController reads a body): no 413 before the 404 or 405.
        for (var type : List.of(FORM, "multipart/form-data; boundary=XyZ")) {
            for (var c : List.of(new Case("PUT", "/api/scan", 405), new Case("POST", "/api/history", 405),
                    new Case("POST", "/healthz", 405), new Case("POST", "/nope", 404))) {
                var answer = raw().answerBeforeBody(c.method(), c.path(), authAnd(type), urlencoded(2 * RawHttp.MIB),
                        Framing.CONTENT_LENGTH);
                assertThat(answer.status()).as("%s %s %s", type, c.method(), c.path()).isEqualTo(c.status());
            }
        }
        for (var headers : List.of(authAnd(FORM), authAnd("application/octet-stream"), Map.of("Cookie", cookie()))) {
            var answer = raw().answerBeforeBody("POST", "/api/scan", headers, urlencoded(2 * RawHttp.MIB), Framing.CONTENT_LENGTH);
            assertThat(answer.status()).as("%s", headers).isEqualTo(413); // every Content-Type, none included
            assertThat(answer.json().path("error").asString()).isEqualTo(Requests.UPLOAD_TOO_LARGE);
        }
        var anonymous = raw().answerBeforeBody("POST", "/api/scan", Map.of("Content-Type", FORM), urlencoded(2 * RawHttp.MIB),
                Framing.CONTENT_LENGTH);
        assertThat(anonymous.status()).isEqualTo(401); // auth first
    }

    @Test
    void springsFormContentFilterIsOff() {
        assertThat(context.getBeansOfType(FormContentFilter.class)).isEmpty();
    }

    /**
     * Nothing reads a PUT, PATCH or DELETE form before auth: the 401 comes before a byte of the 64 MiB body is sent.
     * Tomcat then drops up to 2 MB of it and closes the connection; the server stays up.
     */
    @Test
    void anonymousFormWritesAre401BeforeTheBodyIsRead() {
        for (var method : List.of("PUT", "PATCH", "DELETE")) {
            for (var framing : Framing.values()) {
                var answer = raw().answerBeforeBody(method, "/api/scan", Map.of("Content-Type", FORM),
                        urlencoded(64 * RawHttp.MIB), framing);
                assertThat(answer.status()).as("%s %s", method, framing).isEqualTo(401);
                assertThat(http().get("/healthz", Map.of()).status()).isEqualTo(200);
            }
        }
    }

    @Test
    void moreThanTenPartsIs413() {
        var parts = new ArrayList<Part>();
        for (int i = 0; i < 11; i++) {
            parts.add(new Part("p" + i, "v".getBytes(StandardCharsets.UTF_8), null));
        }
        assertJsonError(http().multipart(parts, Map.of()), 413);
        assertThat(http().multipart(parts.subList(0, 9), Map.of()).status()).isEqualTo(400); // no email, no text: empty
    }

    // --- cross-site writes, detector failures ------------------------------------------------------------------------------

    @Test
    void crossSitePostsAreRefused() {
        for (var headers : List.of(Map.of("Sec-Fetch-Site", "cross-site"), Map.of("Sec-Fetch-Site", "same-site"),
                Map.of("Origin", "http://evil.example.test"))) {
            var response = http().multipart(List.of(new Part("text", "hello".getBytes(StandardCharsets.UTF_8), null)), headers);
            assertJsonError(response, 403);
            assertThat(response.json().path("error").asString()).isEqualTo("cross-site request refused");
        }
        assertThat(http().multipart(List.of(new Part("text", "hello".getBytes(StandardCharsets.UTF_8), null)),
                Map.of("Sec-Fetch-Site", "same-origin", "Origin", "http://127.0.0.1:" + port)).status()).isEqualTo(200);
    }

    @Test
    void detectorFailuresAreJson500And503AndNothingIsRecorded() {
        var before = http().get("/api/history?limit=100").json().path("scans").size();
        var failed = http().scanText("FAIL-RULES");
        assertJsonError(failed, 500);
        assertThat(failed.json().path("error").asString()).isEqualTo("the analysis failed");
        var unavailable = http().scanText("RESET");
        assertJsonError(unavailable, 503);
        assertThat(unavailable.json().path("error").asString()).isEqualTo("the analysis service is unavailable");
        assertThat(http().get("/api/history?limit=100").json().path("scans").size()).isEqualTo(before);
        assertThat(log.events("detector_unavailable")).anySatisfy(e -> assertThat(e).containsEntry("reason", "reset"));
        assertThat(log.events("analysis_failed")).anySatisfy(e -> assertThat(e).containsEntry("error", "ValueError"));
    }

    // --- history ----------------------------------------------------------------------------------------------------------

    // test_history_endpoint_lists_latest_scans_without_content
    @Test
    void historyListsTheLatestScansNewestFirstWithOnlyTheStoredColumns() {
        var first = http().scanText("History row one.").json().path("email_sha256").asString();
        var second = http().scanText("History row two.").json().path("email_sha256").asString();
        var body = http().get("/api/history?limit=2").json();
        assertThat(body.propertyNames()).containsExactly("scans");
        var scans = body.path("scans");
        assertThat(scans.get(0).path("email_sha256").asString()).isEqualTo(second);
        assertThat(scans.get(1).path("email_sha256").asString()).isEqualTo(first);
        for (var row : scans) {
            assertThat(row.propertyNames()).containsExactly("scanned_at", "email_sha256", "sender_domain", "verdict", "score", "signals",
                    "scanned_by");
            assertThat(row.path("scanned_by").asString()).isEqualTo("anna");
            assertThat(row.path("scanned_at").asString()).matches("\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d(\\.\\d{6})?\\+00:00");
        }
        for (int i = 0; i < 25; i++) {
            http().scanText("History fill " + i);
        }
        assertThat(http().get("/api/history").json().path("scans").size()).isEqualTo(20);
        assertThat(http().get("/api/history?limit=0").json().path("scans").size()).isEqualTo(20);
        assertThat(http().get("/api/history?limit=-3").json().path("scans").size()).isEqualTo(1);
        assertThat(http().get("/api/history?limit=7").json().path("scans").size()).isEqualTo(7);
        assertThat(http().get("/api/history?limit=%207").json().path("scans").size()).isEqualTo(20); // ASCII digits only
        // Read from the raw query: a bad escape is text, not a number, so 20 (Tomcat's getParameter would throw on it,
        // anywhere in the query: a 500). Sent raw: java.net.URI refuses these.
        assertThat(historySize("?limit=%G")).isEqualTo(20);
        assertThat(historySize("?x=%G&limit=7")).isEqualTo(7);
        assertThat(historySize("?limit=%FF")).isEqualTo(20);
        assertThat(historySize("?limit=%37")).isEqualTo(7);
        assertThat(historySize("?limit=7&limit=8")).isEqualTo(7);
        assertThat(historySize("?limit=+7")).isEqualTo(20); // '+' is a space
        assertThat(historySize("?limit")).isEqualTo(20);
    }

    private int historySize(String query) {
        var answer = raw().send("GET", "/api/history" + query, Map.of("Cookie", cookie()), Body.of(new byte[0]),
                Framing.CONTENT_LENGTH);
        assertThat(answer.status()).isEqualTo(200);
        return answer.json().path("scans").size();
    }

    // --- the HTTP layer around the form parser ------------------------------------------------------------------------

    private static final String TEXT_FORM = "--x\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\nhello\r\n--x--\r\n";

    /** A request as bytes: the head's lines, each ending with CRLF, the blank line, then the body. */
    private static byte[] rawRequest(List<String> head, String body) {
        return (String.join("\r\n", head) + "\r\n\r\n" + body).getBytes(StandardCharsets.ISO_8859_1);
    }

    /** One chunk of a chunked body: the size in hex, CRLF, the data, CRLF. */
    private static String chunk(String data) {
        return Integer.toHexString(data.length()) + "\r\n" + data + "\r\n";
    }

    private static void assertJsonError(RawHttp.Answer answer, int status, String message) {
        assertThat(answer.status()).isEqualTo(status);
        assertThat(answer.header("Content-Type")).startsWith("application/json");
        assertThat(answer.json().toString()).isEqualTo("{\"error\":\"" + message + "\"}");
        RequestContextFilter.SECURITY_HEADERS.forEach((name, value) -> assertThat(answer.header(name)).as(name).isEqualTo(value));
    }

    /** The request's log line has this status, and no error line was written for it. */
    private static void assertLoggedOnlyAsRequest(String requestId, int status) {
        assertThat(log.events("request")).filteredOn(e -> requestId.equals(e.get("request_id")))
                .singleElement().satisfies(e -> assertThat(e).containsEntry("status", status));
        assertThat(log.lines()).filteredOn(e -> requestId.equals(e.get("request_id")))
                .allSatisfy(e -> assertThat(e).containsEntry("event", "request"));
    }

    /**
     * A body that can't be read: a bad chunk-size line, a chunk without its CRLF, a chunked body that ends before its
     * last chunk. Tomcat throws an IOException for each and marks the response as a 400 itself; the answer (through the
     * /error page) is JSON with the security headers, and no error line is written. The client gets it, then Tomcat closes
     * the connection.
     */
    @Test
    void aBodyThatCantBeReadIs400() {
        record Case(String id, String contentType, String body, boolean endInput) {
        }
        var multipart = "multipart/form-data; boundary=x";
        var cases = List.of(
                new Case("bad-chunk-size-multipart", multipart,
                        chunk(TEXT_FORM.substring(0, 20)) + "zz\r\n" + TEXT_FORM.substring(20) + "\r\n0\r\n\r\n", false),
                new Case("bad-chunk-size-urlencoded", FORM, chunk("text=hel") + "zz\r\nlo\r\n0\r\n\r\n", false),
                new Case("chunk-without-crlf", multipart,
                        "5\r\n" + TEXT_FORM.substring(0, 5) + "XX" + chunk(TEXT_FORM.substring(5)) + "0\r\n\r\n", false),
                new Case("no-last-chunk", multipart, chunk(TEXT_FORM.substring(0, 30)), true));
        for (var c : cases) {
            var raw = raw();
            var answer = raw.sendBytes(rawRequest(List.of("POST /api/scan HTTP/1.1", raw.host(), "Cookie: " + cookie(),
                    "Content-Type: " + c.contentType(), "Transfer-Encoding: chunked", "X-Request-Id: " + c.id()), c.body()),
                    c.endInput());
            assertJsonError(answer, 400, "bad request");
            assertThat(answer.header("Connection")).as(c.id()).isEqualTo("close");
            assertLoggedOnlyAsRequest(c.id(), 400);
        }
    }

    /**
     * A Content-Length body cut short (the client sends less, then shuts its side) is a read error, so a 400 too, and the
     * client still reads the answer. But Tomcat reads a multipart form only up to its closing boundary: when the whole
     * form has come, it is scanned, however much was announced.
     */
    @Test
    void aContentLengthBodyCutShortIs400UnlessTheWholeFormHasCome() {
        record Case(String id, String contentType, String body, int status) {
        }
        var multipart = "multipart/form-data; boundary=x";
        for (var c : List.of(new Case("cut-short-urlencoded", FORM, "text=hello", 400),
                new Case("cut-short-multipart", multipart, TEXT_FORM.substring(0, TEXT_FORM.length() - 9), 400),
                new Case("whole-multipart", multipart, TEXT_FORM, 200))) {
            var raw = raw();
            var answer = raw.sendBytes(rawRequest(List.of("POST /api/scan HTTP/1.1", raw.host(), "Cookie: " + cookie(),
                    "Content-Type: " + c.contentType(), "Content-Length: " + (c.body().length() + 100), "X-Request-Id: " + c.id()),
                    c.body()), true);
            if (c.status() == 400) {
                assertJsonError(answer, 400, "bad request");
                assertLoggedOnlyAsRequest(c.id(), 400);
            } else {
                assertThat(answer.status()).isEqualTo(200);
                assertThat(answer.json().path("email_sha256").asString())
                        .isEqualTo(ScanService.sha256Hex("hello".getBytes(StandardCharsets.UTF_8)));
            }
        }
    }

    /**
     * The client resets the connection in the middle of a body, before it gets a 401, or before it gets a long answer.
     * Each fails at another place, and none is an error of the API: a few such lines a minute would raise the alarm for
     * failing scans. Ten times each: whether the reset comes before the answer is written is up to the machine.
     */
    @Test
    void aClientThatResetsTheConnectionLeavesNoErrorLine() throws Exception {
        for (int i = 0; i < 60; i++) { // a history longer than Tomcat's 8 KB buffer: written in pieces
            assertThat(http().scanText("History before a reset " + i).status()).isEqualTo(200);
        }
        record Case(String id, String start, String body, int status) {
        }
        var signedIn = "\r\nCookie: " + cookie();
        var multipart = "\r\nContent-Type: multipart/form-data; boundary=x";
        var cases = List.of(
                new Case("reset-multipart", "POST /api/scan HTTP/1.1" + signedIn + multipart, TEXT_FORM.substring(0, 60), 400),
                new Case("reset-urlencoded", "POST /api/scan HTTP/1.1" + signedIn + "\r\nContent-Type: " + FORM, "text=hel", 400),
                new Case("reset-json", "POST /api/session HTTP/1.1\r\nContent-Type: application/json", "{\"name\"", 400),
                new Case("reset-401", "POST /api/scan HTTP/1.1" + multipart, TEXT_FORM.substring(0, 60), 401),
                new Case("reset-history", "GET /api/history?limit=100 HTTP/1.1" + signedIn, "", 200));
        for (var c : cases) {
            for (int i = 0; i < 10; i++) {
                raw().reset(c.start() + "\r\n" + raw().host() + "\r\nX-Request-Id: " + c.id()
                        + (c.body().isEmpty() ? "" : "\r\nContent-Length: 500") + "\r\nExpect: 100-continue", c.body());
            }
        }
        for (var c : cases) {
            var ended = log.events("request").stream().filter(e -> c.id().equals(e.get("request_id"))).toList();
            for (int i = 0; i < 300 && ended.size() < 10; i++) { // at most 30 s
                Thread.sleep(100);
                ended = log.events("request").stream().filter(e -> c.id().equals(e.get("request_id"))).toList();
            }
            assertThat(ended).as(c.id()).hasSize(10).allSatisfy(e -> assertThat(e).containsEntry("status", c.status()));
        }
        assertThat(log.lines()).filteredOn(e -> String.valueOf(e.get("request_id")).startsWith("reset-"))
                .allSatisfy(e -> assertThat(e).containsEntry("event", "request"));
    }

    /**
     * gunicorn 26.2.0 refuses a repeated Content-Type with 400 before Flask runs (gunicorn http/message.py:154-157,
     * 237-240), where Tomcat would use the first. The API refuses it before auth, with the security headers and a
     * request log line, whatever the method, path and values.
     */
    @Test
    void aRepeatedContentTypeIs400BeforeAuth() {
        var multipart = "Content-Type: multipart/form-data; boundary=x";
        var length = "Content-Length: " + TEXT_FORM.length();
        var auth = "Cookie: " + cookie();
        var heads = List.of(
                List.of("POST /api/scan HTTP/1.1", auth, multipart, "Content-Type: text/plain", length),
                List.of("POST /api/scan HTTP/1.1", auth, "Content-Type: text/plain", multipart, length),
                List.of("POST /api/scan HTTP/1.1", auth, multipart, multipart.toLowerCase(Locale.ROOT), length),
                List.of("POST /api/scan HTTP/1.1", multipart, multipart, length), // no credentials: 400, not 401
                List.of("GET /healthz HTTP/1.1", "Content-Type: text/plain", "Content-Type: text/plain"));
        for (int i = 0; i < heads.size(); i++) {
            var raw = raw();
            var id = "repeated-content-type-" + i;
            var head = new ArrayList<>(heads.get(i));
            head.add(1, raw.host());
            head.add("X-Request-Id: " + id);
            var answer = raw.sendBytes(rawRequest(head, head.getFirst().startsWith("POST") ? TEXT_FORM : ""), false);
            assertJsonError(answer, 400, "bad request");
            assertThat(answer.header("X-Request-Id")).isEqualTo(id);
            assertLoggedOnlyAsRequest(id, 400);
        }
        var raw = raw();
        var once = raw.sendBytes(rawRequest(List.of("POST /api/scan HTTP/1.1", raw.host(), auth, multipart, length), TEXT_FORM), false);
        assertThat(once.status()).isEqualTo(200);
        assertThat(once.json().path("email_sha256").asString()).isEqualTo(ScanService.sha256Hex("hello".getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * Other framing headers gunicorn 26.2.0 refuses with 400 before Flask runs: a repeated Host (gunicorn
     * http/message.py:154-157, 237-240), a repeated Content-Length (gunicorn http/message.py:408-411), and
     * Transfer-Encoding together with Content-Length (gunicorn http/message.py:437-446). Tomcat itself refuses the first
     * two with 400, before any filter: its own HTML page, as gunicorn's is, with no X-Request-Id and no request log
     * line. The third it accepts: it drops the Content-Length, reads the chunked body and closes the connection after
     * the answer (RFC 9112 section 6.3), which gunicorn doesn't.
     */
    @Test
    void tomcatRefusesARepeatedHostOrContentLength() {
        var multipart = "Content-Type: multipart/form-data; boundary=x";
        var length = "Content-Length: " + TEXT_FORM.length();
        var auth = "Cookie: " + cookie();
        var raw = raw();
        var heads = List.of(
                List.of("POST /api/scan HTTP/1.1", raw.host(), "Host: other.example", auth, multipart, length),
                List.of("GET /api/version HTTP/1.1", raw.host(), raw.host(), auth),
                List.of("POST /api/scan HTTP/1.1", raw.host(), auth, multipart, length, length),
                List.of("POST /api/scan HTTP/1.1", raw.host(), auth, multipart, length, "Content-Length: 5"));
        for (var head : heads) {
            var answer = raw.sendBytes(rawRequest(head, head.getFirst().startsWith("POST") ? TEXT_FORM : ""), false);
            assertThat(answer.status()).as("%s", head).isEqualTo(400);
            assertThat(answer.header("Content-Type")).as("%s", head).startsWith("text/html");
            assertThat(answer.header("X-Request-Id")).as("%s", head).isNull();
        }
        var both = raw.sendBytes(rawRequest(List.of("POST /api/scan HTTP/1.1", raw.host(), auth, multipart, "Content-Length: 5",
                "Transfer-Encoding: chunked"), chunk(TEXT_FORM) + "0\r\n\r\n"), false);
        assertThat(both.status()).isEqualTo(200);
        assertThat(both.header("Connection")).isEqualTo("close");
        assertThat(both.json().path("email_sha256").asString()).isEqualTo(ScanService.sha256Hex("hello".getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * A form is UTF-8 whatever charset the request's Content-Type names: ScanInput and ScanForm decode the bytes
     * themselves.
     */
    @Test
    void aCharsetOnTheRequestChangesNothing() {
        var sha = ScanService.sha256Hex("Grüße".getBytes(StandardCharsets.UTF_8));
        for (var body : List.of("text=Grüße", "text=Gr%C3%BC%C3%9Fe")) {
            var response = http().post("/api/scan", body.getBytes(StandardCharsets.UTF_8), FORM + "; charset=iso-8859-1", Map.of());
            assertThat(response.json().path("email_sha256").asString()).as(body).isEqualTo(sha);
        }
        var multipart = Http.multipartBody(List.of(new Part("text", "Grüße".getBytes(StandardCharsets.UTF_8), null)), "x");
        var response = http().post("/api/scan", multipart, "multipart/form-data; boundary=x; charset=iso-8859-1", Map.of());
        assertThat(response.json().path("email_sha256").asString()).isEqualTo(sha);
    }
}
