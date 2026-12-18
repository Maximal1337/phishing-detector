package phishdet.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

import phishdet.config.Env;
import phishdet.log.EventLog;
import phishdet.security.JsonAuthenticationEntryPoint;
import phishdet.testing.Emails;
import phishdet.testing.FakeDetector;
import phishdet.testing.Http;
import phishdet.testing.Http.Part;
import phishdet.testing.Http.Response;

/**
 * The API over HTTP on a real Tomcat, with the fake detector, the memory store and no cache: auth, headers, request ids,
 * errors, input paths, size limits and log lines (tests/test_webapp.py:71-158 and the contract cases that need no
 * compose stack). The contract suite repeats the public part against the Spring Boot image in compose.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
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
            return new Env(Map.of("BASIC_AUTH_USER", Http.USER, "BASIC_AUTH_PASSWORD", Http.PASSWORD,
                    "DETECTOR_URL", DETECTOR.url(), "APP_VERSION", "abc123"));
        }
    }

    @LocalServerPort
    int port;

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
        return new Http(port);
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

    // --- health -----------------------------------------------------------------------------------------------------

    // test_healthz_needs_no_auth_and_no_database
    @Test
    void healthzIsExactlyStatusOkWithoutAuth() {
        var response = http().get("/healthz", Map.of());
        assertThat(response.status()).isEqualTo(200);
        assertThat(response.text()).isEqualTo("{\"status\":\"ok\"}");
        assertThat(response.header("Content-Type")).startsWith("application/json");
        assertSecurityHeaders(response);
        var head = http().send("HEAD", "/healthz", null, Map.of());
        assertThat(head.status()).isEqualTo(200);
        assertThat(head.body()).isEmpty();
    }

    @Test
    void healthzIsExemptByExactPathOnly() {
        assertThat(http().get("/healthz/", Map.of()).status()).isEqualTo(401);
        assertJsonError(http().send("POST", "/healthz", new byte[0], Map.of()), 405);
    }

    // test_successful_health_checks_are_not_logged
    @Test
    void successfulHealthChecksAreNotLogged() {
        var id = "health-check-1";
        http().get("/healthz", Map.of("X-Request-Id", id));
        http().get("/no/such/path", Map.of("X-Request-Id", id));
        assertThat(log.events("request")).filteredOn(e -> id.equals(e.get("request_id"))).extracting(e -> e.get("path"))
                .containsExactly("/no/such/path");
    }

    // --- auth ---------------------------------------------------------------------------------------------------------

    // test_version_is_behind_auth, test_everything_else_needs_the_right_password
    @Test
    void everythingElseNeedsTheRightPassword() {
        var padded = Http.basic(Http.USER, Http.PASSWORD).substring("Basic ".length());
        var refused = new ArrayList<String>();
        refused.add(null);
        refused.addAll(List.of(Http.basic("not-the-user", Http.PASSWORD), Http.basic(Http.USER, "not-the-password"),
                "Bearer x", "Basic !!!!", "Basic " + padded.replace("=", ""), "Basic  " + padded,
                Http.basic(Http.USER, Http.PASSWORD + ":x")));
        for (var header : refused) {
            for (var path : List.of("/api/version", "/api/history", "/", "/static/app.js", "/no/such/path")) {
                var response = http().get(path, header == null ? Map.of() : Map.of("Authorization", header));
                assertThat(response.status()).as("%s %s", header, path).isEqualTo(401);
                assertThat(response.json().toString()).isEqualTo("{\"error\":\"authentication required\"}");
                assertThat(response.header("WWW-Authenticate")).isEqualTo(JsonAuthenticationEntryPoint.CHALLENGE);
                assertSecurityHeaders(response);
            }
            var scan = http().send("POST", "/api/scan", "text=hello".getBytes(StandardCharsets.UTF_8),
                    header == null ? Map.of("Content-Type", "application/x-www-form-urlencoded")
                            : Map.of("Content-Type", "application/x-www-form-urlencoded", "Authorization", header));
            assertThat(scan.status()).isEqualTo(401);
        }
        for (var scheme : List.of("Basic", "basic", "BASIC")) {
            assertThat(http().get("/api/version", Map.of("Authorization", Http.AUTH.replace("Basic", scheme))).status()).isEqualTo(200);
        }
    }

    @Test
    void unknownPathsAre404AfterAuthAndWrongMethods405() {
        assertJsonError(http().get("/no/such/path"), 404);
        assertJsonError(http().get("/static/app.js"), 404); // difference 10
        assertJsonError(http().get("/assets/missing.js"), 404);
        for (var request : List.of(List.of("GET", "/api/scan"), List.of("DELETE", "/api/history"), List.of("PUT", "/api/version"))) {
            var response = http().send(request.get(0), request.get(1), new byte[0], Map.of("Authorization", Http.AUTH));
            assertJsonError(response, 405);
            assertThat(response.header("Allow")).isNotBlank();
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
    void requestIdsAreEchoedOnlyWhenValid() { // difference 6
        assertThat(http().get("/api/version", Map.of("Authorization", Http.AUTH, "X-Request-Id", "abc.DEF_1-2"))
                .header("X-Request-Id")).isEqualTo("abc.DEF_1-2");
        assertThat(http().get("/api/version", Map.of("Authorization", Http.AUTH, "X-Request-Id", "bad id!"))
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
        // An empty file name is a file Python treats as absent: the text is used.
        assertThat(http().multipart(List.of(new Part("email", "x".getBytes(StandardCharsets.UTF_8), ""), new Part("text", text, null)),
                Map.of()).status()).isEqualTo(200);
    }

    @Test
    void anUnreadableMultipartBodyIsAnEmptyForm() {
        var response = http().post("/api/scan", "--x\r\nnot a part".getBytes(StandardCharsets.UTF_8),
                "multipart/form-data; boundary=x", Map.of());
        assertJsonError(response, 400);
        assertThat(response.json().path("error").asString()).isEqualTo(ScanController.EMPTY_INPUT);
    }

    // --- size limits -----------------------------------------------------------------------------------------------------

    private Response multipartOfSize(int total) {
        var boundary = "B".repeat(32);
        var head = ("--" + boundary + "\r\nContent-Disposition: form-data; name=\"email\"; filename=\"big.eml\"\r\n\r\n").getBytes(StandardCharsets.UTF_8);
        var tail = ("\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8);
        var prefix = "From: a@example.com\r\nSubject: size\r\n\r\n".getBytes(StandardCharsets.UTF_8);
        var body = new byte[total];
        java.util.Arrays.fill(body, (byte) 'x');
        System.arraycopy(head, 0, body, 0, head.length);
        System.arraycopy(prefix, 0, body, head.length, prefix.length);
        System.arraycopy(tail, 0, body, total - tail.length, tail.length);
        return http().post("/api/scan", body, "multipart/form-data; boundary=" + boundary, Map.of());
    }

    // test_upload_over_1_mb_is_refused
    @Test
    void multipartBodiesOf1MiBAndMoreAre413() {
        assertThat(multipartOfSize(1_048_575).status()).isEqualTo(200);
        for (var size : List.of(1_048_576, 1_048_577, 2 * 1024 * 1024)) {
            var response = multipartOfSize(size);
            assertJsonError(response, 413);
            assertThat(response.json().path("error").asString()).isEqualTo(Requests.UPLOAD_TOO_LARGE);
        }
    }

    @Test
    void aMultipartTextFieldOver500000BytesIs413() {
        assertThat(http().scanText("é".repeat(250_000)).status()).isEqualTo(200);
        var response = http().scanText("y".repeat(500_001));
        assertJsonError(response, 413);
        assertThat(response.json().path("error").asString()).isEqualTo(Requests.TEXT_TOO_LARGE); // difference 4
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
    void moreThanTenPartsIs413() { // difference 5
        var parts = new ArrayList<Part>();
        for (int i = 0; i < 11; i++) {
            parts.add(new Part("p" + i, "v".getBytes(StandardCharsets.UTF_8), null));
        }
        assertJsonError(http().multipart(parts, Map.of()), 413);
        assertThat(http().multipart(parts.subList(0, 9), Map.of()).status()).isEqualTo(400); // no email, no text: empty
    }

    // --- cross-site writes, detector failures ------------------------------------------------------------------------------

    @Test
    void crossSitePostsAreRefused() { // difference 7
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
            assertThat(row.propertyNames()).containsExactly("scanned_at", "email_sha256", "sender_domain", "verdict", "score", "signals");
            assertThat(row.path("scanned_at").asString()).matches("\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d(\\.\\d{6})?\\+00:00");
        }
        for (int i = 0; i < 25; i++) {
            http().scanText("History fill " + i);
        }
        assertThat(http().get("/api/history").json().path("scans").size()).isEqualTo(20);
        assertThat(http().get("/api/history?limit=0").json().path("scans").size()).isEqualTo(20);
        assertThat(http().get("/api/history?limit=-3").json().path("scans").size()).isEqualTo(1);
        assertThat(http().get("/api/history?limit=7").json().path("scans").size()).isEqualTo(7);
        assertThat(http().get("/api/history?limit=%207").json().path("scans").size()).isEqualTo(20); // difference 13
    }
}
