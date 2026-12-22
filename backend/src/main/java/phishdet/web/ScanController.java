package phishdet.web;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import phishdet.account.Account;
import phishdet.config.Env;
import phishdet.detector.DetectorClient;
import phishdet.history.ScanStore;
import phishdet.log.EventLog;
import phishdet.scan.ScanService;
import phishdet.web.multipart.ClientDisconnected;
import phishdet.web.multipart.FormDataParser;
import phishdet.web.multipart.LimitedStream;
import phishdet.web.multipart.MultipartForm;
import phishdet.web.multipart.OptionsHeader;
import phishdet.web.multipart.TooLarge;

/** The detector's API for the signed-in person: POST /api/scan, GET /api/history, GET /api/version. */
@RestController
@Profile("!migrate & !first-admin")
public class ScanController {

    public static final String EMPTY_INPUT = "send an email file (field 'email') or pasted text (field 'text')";
    static final int DEFAULT_LIMIT = 20;
    static final int MAX_HISTORY = 100;
    private static final Pattern ASCII_INTEGER = Pattern.compile("[+-]?[0-9]+");
    private static final DateTimeFormatter SECONDS = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss");
    /**
     * Werkzeug's form parser as Flask's Request makes it: silent (the default), so a multipart body it can't read is an
     * empty form (werkzeug 3.1.9 wrappers/request.py:254-266, werkzeug 3.1.9 formparser.py:184, 253-257).
     */
    private static final FormDataParser FORM_PARSER =
            new FormDataParser(ScanInput.MAX_TEXT_FIELD_BYTES, ScanInput.MAX_FORM_PARTS, true);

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
    public ResponseEntity<?> scan(@AuthenticationPrincipal Account person, HttpServletRequest request) throws IOException {
        byte[] raw;
        // Werkzeug's Request.mimetype (the value, lower-cased) and mimetype_params: the Content-Type read by
        // parse_options_header (werkzeug 3.1.9 sansio/request.py:328-351).
        var contentType = OptionsHeader.parse(request.getContentType());
        var mimetype = contentType.value().toLowerCase(Locale.ROOT);
        if (mimetype.equals("multipart/form-data")) {
            MultipartForm form;
            try {
                // Request.stream: the body through LimitedStream, at most MAX_BODY_BYTES (Flask's MAX_CONTENT_LENGTH)
                // (werkzeug 3.1.9 wrappers/request.py:331-365).
                var stream = LimitedStream.getInputStream(request.getInputStream(), request.getContentLengthLong(),
                        RequestSizeLimitFilter.MAX_BODY_BYTES);
                form = FORM_PARSER.parse(stream, mimetype, contentType.options());
            } catch (TooLarge tooLarge) {
                // A "text" field over 500,000 bytes gets its own message; every other limit has the upload's.
                boolean pastedText = tooLarge.reason() == TooLarge.Reason.FIELD && "text".equals(tooLarge.field());
                return error(HttpStatus.CONTENT_TOO_LARGE, pastedText ? Requests.TEXT_TOO_LARGE : Requests.UPLOAD_TOO_LARGE);
            }
            raw = ScanInput.multipartInput(form);
        } else if (mimetype.equals("application/x-www-form-urlencoded")) {
            // At most one byte more than the limit is read: a chunked body has no Content-Length, so nothing has
            // checked its size yet. Tomcat drops the unread rest (up to max-swallow-size, then it closes the connection).
            byte[] body;
            try {
                body = request.getInputStream().readNBytes(RequestSizeLimitFilter.MAX_BODY_BYTES + 1);
            } catch (IOException readError) {
                // Werkzeug reads this body through LimitedStream too, where a read error is a 400
                // (werkzeug 3.1.9 wsgi.py:573-575, 499-515).
                throw new ClientDisconnected(readError);
            }
            if (body.length > RequestSizeLimitFilter.MAX_BODY_BYTES) { // refused whole, not cut to its first MiB
                return error(HttpStatus.CONTENT_TOO_LARGE, Requests.UPLOAD_TOO_LARGE);
            }
            raw = ScanInput.urlencodedField(body, "text").orElse("").getBytes(StandardCharsets.UTF_8);
        } else {
            raw = new byte[0];
        }
        if (ScanInput.isBlank(raw)) {
            return error(HttpStatus.BAD_REQUEST, EMPTY_INPUT);
        }
        var outcome = scans.scan(person, raw, Requests.requestId(request));
        var fields = new LinkedHashMap<String, Object>();
        fields.put("verdict", outcome.verdict());
        fields.put("score", outcome.score());
        fields.put("cache_hit", outcome.cached());
        Requests.logFields(request, fields);
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(outcome.body());
    }

    @GetMapping("/api/history")
    public ResponseEntity<?> history(@AuthenticationPrincipal Account person, HttpServletRequest request) {
        // request.args as Werkzeug builds it from the raw query (werkzeug 3.1.9 wrappers/request.py:137,
        // sansio/request.py:157-177), never Tomcat's getParameter: Tomcat throws on a bad escape such as %G or %FF
        // anywhere in the query, where Werkzeug keeps it as text and the limit falls back to 20.
        var query = request.getQueryString();
        int limit = limit(query == null ? null
                : ScanInput.urlencodedField(query.getBytes(StandardCharsets.ISO_8859_1), "limit").orElse(null));
        List<ScanStore.StoredScan> rows;
        try {
            rows = store.latest(person, limit);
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
            item.put("scanned_by", row.scannedBy());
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
     * optional sign are read; Python's int() also takes spaces, underscores and other digits.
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
