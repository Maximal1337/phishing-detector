package phishdet.web;

import java.io.IOException;
import java.math.BigInteger;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.Part;
import phishdet.config.Env;
import phishdet.detector.DetectorClient;
import phishdet.history.ScanStore;
import phishdet.log.EventLog;
import phishdet.scan.ScanService;

/** The frozen public API: POST /api/scan, GET /api/history, GET /api/version (webapp/__init__.py:154-230). */
@RestController
@Profile("!migrate")
public class ScanController {

    public static final String EMPTY_INPUT = "send an email file (field 'email') or pasted text (field 'text')";
    static final int DEFAULT_LIMIT = 20;
    static final int MAX_HISTORY = 100;
    private static final Pattern ASCII_INTEGER = Pattern.compile("[+-]?[0-9]+");
    private static final DateTimeFormatter SECONDS = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss");

    private final ScanService scans;
    private final ScanStore store;
    private final DetectorClient detector;
    private final String version;

    public ScanController(ScanService scans, ScanStore store, DetectorClient detector, Env env) {
        this.scans = scans;
        this.store = store;
        this.detector = detector;
        this.version = env.get("APP_VERSION", "dev");
    }

    @PostMapping("/api/scan")
    public ResponseEntity<?> scan(HttpServletRequest request) throws IOException, ServletException {
        byte[] raw;
        var mimetype = ScanInput.mimetype(request.getContentType());
        if (mimetype.equals("multipart/form-data")) {
            var parts = request.getParts();
            for (Part part : parts) { // Werkzeug's max_form_memory_size applies to the fields without a file name
                if (part.getSubmittedFileName() == null && part.getSize() > ScanInput.MAX_TEXT_FIELD_BYTES) {
                    return error(HttpStatus.CONTENT_TOO_LARGE,
                            "text".equals(part.getName()) ? Requests.TEXT_TOO_LARGE : Requests.UPLOAD_TOO_LARGE);
                }
            }
            raw = multipartInput(parts);
        } else if (mimetype.equals("application/x-www-form-urlencoded")) {
            raw = ScanInput.urlencodedField(request.getInputStream().readAllBytes(), "text")
                    .orElse("").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        } else {
            raw = new byte[0];
        }
        if (ScanInput.isBlank(raw)) {
            return error(HttpStatus.BAD_REQUEST, EMPTY_INPUT);
        }
        var outcome = scans.scan(raw, Requests.requestId(request));
        var fields = new LinkedHashMap<String, Object>();
        fields.put("verdict", outcome.verdict());
        fields.put("score", outcome.score());
        fields.put("cache_hit", outcome.cached());
        Requests.logFields(request, fields);
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(outcome.body());
    }

    /** A file in the "email" part wins if it has a file name (even when empty); otherwise the "text" field. */
    private static byte[] multipartInput(java.util.Collection<Part> parts) throws IOException {
        for (Part part : parts) {
            if ("email".equals(part.getName()) && part.getSubmittedFileName() != null) {
                if (!part.getSubmittedFileName().isEmpty()) {
                    try (var in = part.getInputStream()) {
                        return in.readAllBytes();
                    }
                }
                break; // FileStorage without a file name is false in Python: fall back to the text field
            }
        }
        for (Part part : parts) {
            if ("text".equals(part.getName()) && part.getSubmittedFileName() == null) {
                try (var in = part.getInputStream()) {
                    return ScanInput.textField(in.readAllBytes(), part.getContentType());
                }
            }
        }
        return new byte[0];
    }

    @GetMapping("/api/history")
    public ResponseEntity<?> history(HttpServletRequest request) {
        int limit = limit(request.getParameter("limit"));
        List<ScanStore.StoredScan> rows;
        try {
            rows = store.latest(limit);
        } catch (RuntimeException error) {
            EventLog.warn("history_read_failed", "error", EventLog.errorName(error), "request_id",
                    Requests.requestId(request));
            return error(HttpStatus.SERVICE_UNAVAILABLE, "the scan history is unavailable");
        }
        var scans = rows.stream().map(row -> {
            var item = new LinkedHashMap<String, Object>();
            item.put("scanned_at", isoformat(row.scannedAt()));
            item.put("email_sha256", row.emailSha256());
            item.put("sender_domain", row.senderDomain());
            item.put("verdict", row.verdict());
            item.put("score", row.score());
            item.put("signals", row.signalIds());
            return item;
        }).toList();
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(Map.of("scans", scans));
    }

    @GetMapping("/api/version")
    public ResponseEntity<?> version(HttpServletRequest request) {
        var body = new LinkedHashMap<String, Object>();
        body.put("version", version);
        body.put("rules_version", detector.tracker().current(Requests.requestId(request)));
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(body);
    }

    /**
     * request.args.get("limit", 20, type=int), then "or 20" and the bounds 1..100. Only plain ASCII digits with an
     * optional sign are read; Python's int() also takes spaces, underscores and other digits (difference 13).
     */
    static int limit(String given) {
        if (given == null || !ASCII_INTEGER.matcher(given).matches()) {
            return DEFAULT_LIMIT;
        }
        var value = new BigInteger(given);
        if (value.signum() == 0) {
            return DEFAULT_LIMIT;
        }
        return value.max(BigInteger.ONE).min(BigInteger.valueOf(MAX_HISTORY)).intValue();
    }

    /** datetime.isoformat() of a UTC time: +00:00, and the microseconds only when they aren't zero. */
    static String isoformat(OffsetDateTime time) {
        var utc = time.withOffsetSameInstant(ZoneOffset.UTC);
        int micros = utc.getNano() / 1000;
        return SECONDS.format(utc) + (micros == 0 ? "" : String.format(java.util.Locale.ROOT, ".%06d", micros)) + "+00:00";
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String message) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(Map.of("error", message));
    }
}
