package phishdet.detector;

import java.io.IOException;
import java.net.ConnectException;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;
import java.nio.channels.UnresolvedAddressException;
import java.time.Duration;
import java.util.ArrayList;

import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * The detector service's internal API (detector_service/), over the JDK HttpClient forced to HTTP/1.1 (its
 * default, HTTP/2, would try an h2c upgrade on http://).
 * <ul>
 * <li>Connect timeout 1 s. Read timeout 11 s for /analysis, longer than gunicorn's 10 s kill, so the CPU bound is the
 * process kill and no work is orphaned; 2 s for /verdict and /version.</li>
 * <li>No retries on a timeout or a 5xx: a hostile input would cost double. The pipeline's single redo after a 409 or a
 * 422 is ScanService's.</li>
 * <li>{@code static} and {@code result} stay Jackson nodes and are passed on verbatim: no key renaming, no dropped
 * nulls.</li>
 * </ul>
 */
public final class DetectorClient {

    public static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(1);
    public static final Duration ANALYSIS_TIMEOUT = Duration.ofSeconds(11);
    public static final Duration QUICK_TIMEOUT = Duration.ofSeconds(2);

    /** /analysis: the rules version that made it and the static part (StaticAnalysis.to_dict()). */
    public record Analysis(String rulesVersion, ObjectNode staticPart) {
    }

    /** The history fact the API computed: ok with the count of earlier trusted flags (0 or more), unavailable, or skipped. */
    public record HistoryFact(String status, int trustedFlags) {
        public static HistoryFact ok(int trustedFlags) {
            return new HistoryFact("ok", trustedFlags);
        }

        public static HistoryFact unavailable() {
            return new HistoryFact("unavailable", 0);
        }

        public static HistoryFact skipped() {
            return new HistoryFact("skipped", 0);
        }
    }

    private record Answer(int status, JsonNode body) {
        String error() {
            return body != null && body.path("error").isString() ? body.path("error").stringValue() : null;
        }
    }

    private static final JsonMapper JSON = JsonMapper.shared();

    private final RestClient analysisClient;
    private final RestClient quickClient;
    private final RulesVersionTracker tracker;

    public DetectorClient(String baseUrl) {
        this(baseUrl, ANALYSIS_TIMEOUT, QUICK_TIMEOUT);
    }

    /** With other read timeouts (the tests). */
    public DetectorClient(String baseUrl, Duration analysisTimeout, Duration quickTimeout) {
        var http = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER) // a redirect is an answer the API can't use
                .build();
        this.analysisClient = RestClient.builder().baseUrl(baseUrl).requestFactory(factory(http, analysisTimeout)).build();
        this.quickClient = RestClient.builder().baseUrl(baseUrl).requestFactory(factory(http, quickTimeout)).build();
        this.tracker = new RulesVersionTracker(this::version);
    }

    private static JdkClientHttpRequestFactory factory(HttpClient http, Duration readTimeout) {
        var factory = new JdkClientHttpRequestFactory(http);
        factory.setReadTimeout(readTimeout);
        return factory;
    }

    public RulesVersionTracker tracker() {
        return tracker;
    }

    /** POST /internal/v1/analysis with the raw bytes. */
    public Analysis analyze(byte[] raw, String requestId) {
        var answer = call(analysisClient, "/internal/v1/analysis", MediaType.APPLICATION_OCTET_STREAM, raw, requestId);
        if (answer.status() == 200 && answer.body().path("static") instanceof ObjectNode staticPart
                && answer.body().path("rules_version").isString()) {
            var rulesVersion = answer.body().path("rules_version").stringValue();
            tracker.observe(rulesVersion);
            return new Analysis(rulesVersion, staticPart);
        }
        throw failure(answer);
    }

    /** POST /internal/v1/verdict: the result for this static part and history fact. */
    public ObjectNode verdict(String rulesVersion, ObjectNode staticPart, HistoryFact fact, String requestId) {
        var body = JSON.createObjectNode();
        body.put("rules_version", rulesVersion);
        body.set("static", staticPart);
        var history = body.putObject("facts").putObject("history").put("status", fact.status());
        if (fact.status().equals("ok")) {
            history.put("trusted_flags", fact.trustedFlags());
        }
        var answer = call(quickClient, "/internal/v1/verdict", MediaType.APPLICATION_JSON,
                JSON.writeValueAsBytes(body), requestId);
        if (answer.status() == 200 && answer.body().path("result") instanceof ObjectNode result) {
            tracker.observe(answer.body().path("rules_version").stringValue(null));
            return result;
        }
        if (answer.status() == 409 && "rules_version_mismatch".equals(answer.error())) {
            var current = answer.body().path("rules_version").stringValue(null);
            tracker.observe(current);
            throw new DetectorException.RulesVersionMismatch(current);
        }
        if (answer.status() == 422 && "bad_static".equals(answer.error())) {
            throw new DetectorException.BadStatic();
        }
        throw failure(answer);
    }

    /** GET /internal/v1/version. */
    public RulesVersionTracker.Version version(String requestId) {
        Answer answer;
        try {
            answer = quickClient.get().uri("/internal/v1/version").headers(h -> requestIdHeader(h, requestId))
                    .exchange((request, response) -> read(response.getStatusCode().value(), response.getBody().readAllBytes()),
                            true);
        } catch (ResourceAccessException failed) {
            throw unavailable(failed);
        }
        if (answer.status() == 200 && answer.body().path("rules_version").isString()
                && answer.body().path("trusted_signals").isArray()) {
            var signals = new ArrayList<String>();
            answer.body().path("trusted_signals").forEach(s -> signals.add(s.asString()));
            return new RulesVersionTracker.Version(answer.body().path("rules_version").stringValue(), signals);
        }
        throw failure(answer);
    }

    private static Answer call(RestClient client, String path, MediaType type, byte[] body, String requestId) {
        try {
            return client.post().uri(path).contentType(type).headers(h -> requestIdHeader(h, requestId)).body(body)
                    .exchange((request, response) -> read(response.getStatusCode().value(), response.getBody().readAllBytes()),
                            true);
        } catch (ResourceAccessException failed) {
            throw unavailable(failed);
        }
    }

    /** The API's request id goes on to the detector, so both apps' log lines can be matched. */
    private static void requestIdHeader(org.springframework.http.HttpHeaders headers, String requestId) {
        if (requestId != null) {
            headers.set("X-Request-Id", requestId);
        }
    }

    private static Answer read(int status, byte[] body) {
        try {
            return new Answer(status, JSON.readTree(body));
        } catch (JacksonException notJson) {
            return new Answer(status, JSON.missingNode());
        }
    }

    /** 500 analysis_failed is the rules' own failure; anything else the API can't use makes the detector unavailable. */
    private static DetectorException failure(Answer answer) {
        if (answer.status() == 500 && "analysis_failed".equals(answer.error())) {
            var errorClass = answer.body().path("error_class").stringValue("unknown");
            return new DetectorException.AnalysisFailed(errorClass);
        }
        var error = answer.error() != null ? answer.error() : "HTTP" + answer.status();
        return new DetectorException.Unavailable("status", error);
    }

    static DetectorException.Unavailable unavailable(Throwable failed) {
        for (var cause = failed; cause != null; cause = cause.getCause()) {
            if (cause instanceof HttpConnectTimeoutException || cause instanceof ConnectException
                    || cause instanceof UnknownHostException || cause instanceof UnresolvedAddressException) {
                return new DetectorException.Unavailable("connect", cause.getClass().getSimpleName());
            }
            if (cause instanceof HttpTimeoutException) {
                return new DetectorException.Unavailable("timeout", cause.getClass().getSimpleName());
            }
        }
        var root = failed;
        while (!(root instanceof IOException) && root.getCause() != null) { // the first I/O error under the wrapper
            root = root.getCause();
        }
        return new DetectorException.Unavailable("reset", root.getClass().getSimpleName());
    }
}
