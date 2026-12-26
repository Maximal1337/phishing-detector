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
import java.util.concurrent.Semaphore;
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

/** The detector's API for the signed-in person: POST /api/scan, GET /api/history, GET /api/version. */
@RestController
@Profile("!migrate & !first-admin")
public class ScanController {

    public static final String EMPTY_INPUT = "send an email file (field 'email') or pasted text (field 'text')";
    static final String TOO_MANY_SCANS = "too many scans at once; wait for one to finish";
    static final int DEFAULT_LIMIT = 20;
    static final int MAX_HISTORY = 100;
    private static final Pattern ASCII_INTEGER = Pattern.compile("[+-]?[0-9]+");
    private static final DateTimeFormatter SECONDS = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss");

    final OpenScans open = new OpenScans(); // the tests look into it
    /**
     * At most 16 scans and history reads work at once, the others wait. With a pool of 8 connections none of the 16 waits so
     * long for one that the history is wrongly reported unavailable; the first one is opened at start
     * (AppConfig.warmUp). Never held while a body is read: that takes as long as the client likes.
     */
    private final Semaphore work = new Semaphore(16, true);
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
        try (var place = open.enter(person.sub())) {
            if (place == null || !place.startReading()) {
                return error(HttpStatus.TOO_MANY_REQUESTS, TOO_MANY_SCANS);
            }
            byte[] raw;
            try {
                raw = input(request);
            } catch (ScanForm.TooLarge tooLarge) {
                return error(HttpStatus.CONTENT_TOO_LARGE, tooLarge.getMessage());
            } finally {
                place.endReading(); // before the scan waits for anything else
            }
            if (ScanInput.isBlank(raw)) {
                return error(HttpStatus.BAD_REQUEST, EMPTY_INPUT);
            }
            return scanned(person, raw, request);
        }
    }

    /** The bytes to scan, from the body; nothing when it isn't one of the two kinds of form. */
    private static byte[] input(HttpServletRequest request) throws ScanForm.TooLarge, IOException {
        var mimetype = Requests.mimetype(request);
        if (mimetype.equals("multipart/form-data")) {
            return ScanForm.input(request);
        }
        if (!mimetype.equals("application/x-www-form-urlencoded")) {
            return new byte[0];
        }
        // At most one byte more than the limit is read: a chunked body has no Content-Length, so nothing has checked its
        // size yet. Tomcat drops the unread rest (up to max-swallow-size, then it closes the connection).
        byte[] body;
        try {
            body = request.getInputStream().readNBytes(RequestSizeLimitFilter.MAX_BODY_BYTES + 1);
        } catch (IOException readError) {
            throw new ClientDisconnected(readError);
        }
        if (body.length > RequestSizeLimitFilter.MAX_BODY_BYTES) { // refused whole, not cut to its first MiB
            throw new ScanForm.TooLarge(Requests.UPLOAD_TOO_LARGE);
        }
        return ScanInput.urlencodedField(body, "text").orElse("").getBytes(StandardCharsets.UTF_8);
    }

    private ResponseEntity<?> scanned(Account person, byte[] raw, HttpServletRequest request) {
        ScanService.Outcome outcome;
        work.acquireUninterruptibly();
        try {
            outcome = scans.scan(person, raw, Requests.requestId(request));
        } finally {
            work.release();
        }
        var fields = new LinkedHashMap<String, Object>();
        fields.put("verdict", outcome.verdict());
        fields.put("score", outcome.score());
        fields.put("cache_hit", outcome.cached());
        Requests.logFields(request, fields);
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(outcome.body());
    }

    @GetMapping("/api/history")
    public ResponseEntity<?> history(@AuthenticationPrincipal Account person, HttpServletRequest request) {
        // From the raw query, never Tomcat's getParameter: Tomcat throws on a bad escape such as %G or %FF anywhere in
        // the query. Here it is text that isn't a number, so the limit falls back to 20.
        var query = request.getQueryString();
        int limit = limit(query == null ? null
                : ScanInput.urlencodedField(query.getBytes(StandardCharsets.ISO_8859_1), "limit").orElse(null));
        List<ScanStore.StoredScan> rows;
        work.acquireUninterruptibly();
        try {
            rows = store.latest(person, limit);
        } catch (RuntimeException error) {
            EventLog.warn("history_read_failed", "error", EventLog.errorName(error), "cause", EventLog.causeName(error),
                    "request_id", Requests.requestId(request));
            return error(HttpStatus.SERVICE_UNAVAILABLE, "the scan history is unavailable");
        } finally {
            work.release();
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
     * The given limit within 1 and 100; 20 when there is none, for 0, and for anything but ASCII digits with an optional
     * sign.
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
        return SECONDS.format(utc) + (micros == 0 ? "" : String.format(Locale.ROOT, ".%06d", micros)) + "+00:00";
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String message) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(Map.of("error", message));
    }
}
