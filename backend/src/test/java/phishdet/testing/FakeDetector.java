package phishdet.testing;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import phishdet.scan.ScanService;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * A stand-in for detector_service on the JDK's built-in HTTP server: the same four endpoints, status codes and error
 * bodies, with a handful of toy rules instead of phishing_detector. The pipeline's own behaviour (cache, history fact,
 * redo, failure mapping) is what the Java tests check; the real rules are checked by the differential run.
 *
 * <p>Toy rules, by text in the input: "dmarc=pass" auth.dmarc_pass (0), "lookalike" sender.lookalike_domain
 * (35, the trusted signal), "verify your account" content.credential_request (45), "24 hours" content.urgency (10),
 * "http://192.0.2." links.ip_host (30); history.domain_flagged is 30. Verdicts: 50+ phishing, 25+ suspicious. Triggers:
 * "FAIL-RULES" answers 500 analysis_failed, "SLOW" waits {@link #slowMillis}, "HOLD" waits for {@link #release},
 * "RESET" closes without an answer.
 */
public final class FakeDetector implements AutoCloseable {

    public static final List<String> TRUSTED = List.of("sender.lookalike_domain");
    private static final Map<String, Integer> WEIGHTS = Map.of(
            "auth.dmarc_pass", 0, "sender.lookalike_domain", 35, "content.credential_request", 45,
            "content.urgency", 10, "links.ip_host", 30, "history.domain_flagged", 30);
    private static final Pattern FROM = Pattern.compile("(?im)^From:[^\\r\\n]*@([^>\\s]+)");
    private static final JsonMapper JSON = JsonMapper.shared();

    private final HttpServer server;
    public volatile String rulesVersion = "aaaaaaaaaaaa";
    public volatile int slowMillis = 3000;
    /** When set, /verdict answers 409 this many times before it accepts (a rollout in progress). */
    public final AtomicInteger mismatches = new AtomicInteger();
    public final AtomicInteger analyses = new AtomicInteger();
    /** The analyses of "HOLD" that have come, and what they wait for. */
    public final AtomicInteger held = new AtomicInteger();
    public final CountDownLatch release = new CountDownLatch(1);
    public final AtomicInteger verdicts = new AtomicInteger();
    public final AtomicInteger versions = new AtomicInteger();
    public final AtomicInteger upgrades = new AtomicInteger();
    public final List<JsonNode> facts = new CopyOnWriteArrayList<>();
    public final List<String> requestIds = new CopyOnWriteArrayList<>();

    public FakeDetector() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/internal/v1/version", this::version);
        server.createContext("/internal/v1/analysis", this::analysis);
        server.createContext("/internal/v1/verdict", this::verdict);
        server.createContext("/healthz", exchange -> send(exchange, 200, JSON.createObjectNode().put("status", "ok")));
        server.start();
    }

    public String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @Override
    public void close() {
        server.stop(0);
    }

    private void version(HttpExchange exchange) throws IOException {
        versions.incrementAndGet();
        var body = JSON.createObjectNode().put("rules_version", rulesVersion).put("python", "fake");
        TRUSTED.forEach(body.putArray("trusted_signals")::add);
        send(exchange, 200, body);
    }

    private void analysis(HttpExchange exchange) throws IOException {
        analyses.incrementAndGet();
        if (exchange.getRequestHeaders().containsKey("Upgrade")) {
            upgrades.incrementAndGet();
        }
        requestIds.add(String.valueOf(exchange.getRequestHeaders().getFirst("X-Request-Id")));
        byte[] raw = exchange.getRequestBody().readAllBytes();
        var text = new String(raw, StandardCharsets.UTF_8);
        if (text.contains("RESET")) {
            exchange.close(); // no status line at all: the client sees the connection end
            return;
        }
        if (text.contains("SLOW")) {
            sleep(slowMillis);
        }
        if (text.contains("HOLD")) {
            held.incrementAndGet();
            try {
                release.await();
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
            }
        }
        if (text.contains("FAIL-RULES")) {
            send(exchange, 500, JSON.createObjectNode().put("error", "analysis_failed").put("error_class", "ValueError"));
            return;
        }
        send(exchange, 200, JSON.createObjectNode().put("rules_version", rulesVersion).set("static", staticPart(raw, text)));
    }

    /** What the toy rules find in this input, in StaticAnalysis.to_dict()'s shape. */
    public static ObjectNode staticPart(byte[] raw, String text) {
        var from = FROM.matcher(text);
        boolean email = text.matches("(?s)^[A-Za-z-]+:.*") && from.find();
        var node = JSON.createObjectNode();
        node.put("input_type", email ? "email" : "body_only");
        if (email) {
            node.put("sender_domain", from.group(1).toLowerCase(Locale.ROOT));
        } else {
            node.putNull("sender_domain");
        }
        node.put("email_sha256", text.contains("WRONG-SHA") ? "0".repeat(64) : ScanService.sha256Hex(raw));
        var findings = node.putArray("findings");
        var lower = text.toLowerCase(Locale.ROOT);
        finding(findings, lower.contains("dmarc=pass"), "auth.dmarc_pass", "DMARC passed for the sender's domain");
        finding(findings, lower.contains("lookalike"), "sender.lookalike_domain", "The sender's domain imitates a brand");
        finding(findings, lower.contains("verify your account"), "content.credential_request", "Asks to verify an account");
        finding(findings, lower.contains("24 hours"), "content.urgency", "Urgent wording");
        finding(findings, lower.contains("http://192.0.2."), "links.ip_host", "A link to a bare IP address");
        var notes = node.putArray("notes");
        if (!email) {
            notes.add("Body only: no headers to check");
        }
        return node;
    }

    private static void finding(ArrayNode findings, boolean present, String id, String reason) {
        if (present) {
            findings.addObject().put("id", id).put("reason", reason).putArray("evidence").add("evidence of " + id);
        }
    }

    private void verdict(HttpExchange exchange) throws IOException {
        verdicts.incrementAndGet();
        JsonNode body;
        try {
            body = JSON.readTree(exchange.getRequestBody().readAllBytes());
        } catch (RuntimeException notJson) {
            send(exchange, 400, error("bad_request"));
            return;
        }
        if (!rulesVersion.equals(body.path("rules_version").stringValue(null)) || mismatches.getAndUpdate(n -> Math.max(0, n - 1)) > 0) {
            send(exchange, 409, error("rules_version_mismatch").put("rules_version", rulesVersion));
            return;
        }
        var staticPart = body.path("static");
        if (!readable(staticPart)) {
            send(exchange, 422, error("bad_static"));
            return;
        }
        var history = body.path("facts").path("history");
        facts.add(history);
        var status = history.path("status").stringValue(null);
        boolean email = "email".equals(staticPart.path("input_type").stringValue(null))
                && staticPart.path("sender_domain").isString() && !staticPart.path("sender_domain").stringValue().isEmpty();
        if ("skipped".equals(status) && email) {
            send(exchange, 422, error("history_required"));
            return;
        }
        if (!List.of("ok", "unavailable", "skipped").contains(status)
                || ("ok".equals(status) && !(history.path("trusted_flags").isInt() && history.path("trusted_flags").asInt() >= 0))) {
            send(exchange, 400, error("bad_request"));
            return;
        }
        send(exchange, 200, JSON.createObjectNode().put("rules_version", rulesVersion).set("result", finish(staticPart, status,
                history.path("trusted_flags").asInt(0), email)));
    }

    private static ObjectNode finish(JsonNode staticPart, String status, int flags, boolean email) {
        var indicators = JSON.createArrayNode();
        var notes = JSON.createArrayNode();
        staticPart.path("notes").forEach(notes::add);
        int score = 0;
        for (JsonNode finding : staticPart.path("findings")) {
            score += indicator(indicators, finding.path("id").asString(), finding.path("reason").asString(), finding.path("evidence"));
        }
        var historyStatus = email ? status : "skipped";
        if (email && "ok".equals(status) && flags > 0) {
            var evidence = JSON.createArrayNode().add(flags + " earlier phishing scan(s) from " + staticPart.path("sender_domain").asString());
            score += indicator(indicators, "history.domain_flagged", "Mail from this sender domain was flagged", evidence);
        }
        if (email && "unavailable".equals(status)) {
            notes.add("The scan history could not be read");
        }
        score = Math.min(100, score);
        var verdict = verdictFor(score);
        String raisedFrom = null;
        String raiseReason = null;
        if (email && "unavailable".equals(status) && !verdictFor(Math.min(100, score + 30)).equals(verdict)) {
            raisedFrom = verdict;
            verdict = verdictFor(Math.min(100, score + 30));
            raiseReason = "history unavailable";
        }
        var result = JSON.createObjectNode();
        result.put("input_type", staticPart.path("input_type").asString());
        result.put("verdict", verdict);
        result.put("score", score);
        result.set("indicators", indicators);
        result.set("notes", notes);
        result.set("sender_domain", staticPart.path("sender_domain"));
        result.put("email_sha256", staticPart.path("email_sha256").asString());
        result.put("history_status", historyStatus);
        result.put("raised_from", raisedFrom);
        result.put("raise_reason", raiseReason);
        return result;
    }

    private static int indicator(ArrayNode indicators, String id, String reason, JsonNode evidence) {
        int weight = WEIGHTS.getOrDefault(id, 5);
        var item = indicators.addObject().put("id", id).put("category", id.split("\\.")[0]).put("weight", weight).put("reason", reason);
        item.set("evidence", evidence);
        return weight;
    }

    private static String verdictFor(int score) {
        return score >= 50 ? "phishing" : score >= 25 ? "suspicious" : "likely_legitimate";
    }

    private static boolean readable(JsonNode staticPart) {
        if (!staticPart.isObject()) {
            return false;
        }
        for (var key : List.of("input_type", "sender_domain", "email_sha256", "findings", "notes")) {
            if (!staticPart.has(key)) {
                return false;
            }
        }
        for (JsonNode finding : staticPart.path("findings")) {
            // Stricter than the API's own check on cached entries, so the 422 redo can be tested.
            if (!finding.has("id") || !finding.has("reason") || !finding.path("evidence").isArray()) {
                return false;
            }
        }
        return staticPart.path("findings").isArray();
    }

    private static ObjectNode error(String code) {
        return JSON.createObjectNode().put("error", code);
    }

    private static void send(HttpExchange exchange, int status, JsonNode body) throws IOException {
        byte[] bytes = JSON.writeValueAsBytes(body);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (var out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static void sleep(int millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    /** The ids of a result's indicators. */
    public static List<String> ids(JsonNode result) {
        var ids = new ArrayList<String>();
        result.path("indicators").forEach(i -> ids.add(i.path("id").asString()));
        return ids;
    }
}
