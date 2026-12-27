package phishdet.web;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ThreadLocalRandom;
import java.util.regex.Pattern;

import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import phishdet.log.EventLog;

/**
 * The outermost of the API's filters (config/WebConfig). Not Spring's own
 * {@code org.springframework.web.filter.RequestContextFilter}, which Spring Boot also registers. It
 * <ul>
 * <li>sets the four security headers and X-Request-Id before anything else runs, so
 * 401, 403, 404, 405, 413 and 5xx carry them too;</li>
 * <li>keeps a caller's X-Request-Id only if it matches {@code ^[A-Za-z0-9._-]{1,64}$}, and otherwise makes a new
 * random one of 32 hex digits;</li>
 * <li>refuses a request with more than one Content-Type header with 400, before auth;</li>
 * <li>times the request and writes its "request" log line; a 200 on /healthz or /readyz isn't logged;</li>
 * <li>turns an exception nothing else handled into a JSON 500 and an {@code unhandled_error} line, unless the client is
 * gone.</li>
 * </ul>
 */
public final class RequestContextFilter extends OncePerRequestFilter {

    public static final Map<String, String> SECURITY_HEADERS = Map.of(
            "Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options", "nosniff",
            "Referrer-Policy", "no-referrer",
            "Cache-Control", "no-store");

    private static final Set<String> HEALTH_CHECKS = Set.of("/healthz", "/readyz");
    private static final Pattern REQUEST_ID = Pattern.compile("[A-Za-z0-9._-]{1,64}");

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        long started = System.nanoTime();
        var requestId = requestId(request.getHeader("X-Request-Id"));
        request.setAttribute(Requests.REQUEST_ID, requestId);
        setHeaders(response, requestId);
        var path = Requests.path(request);
        try {
            if (repeated(request, "Content-Type")) { // 400 before auth, as gunicorn answers before Flask runs
                Requests.writeError(response, HttpServletResponse.SC_BAD_REQUEST, "bad request");
            } else {
                chain.doFilter(request, response);
            }
        } catch (IOException | ServletException | RuntimeException unhandled) {
            if (Requests.clientGone(unhandled)) {
                return; // the request line below is still written
            }
            EventLog.error("unhandled_error", "error", EventLog.errorName(rootCause(unhandled)), "request_id", requestId);
            if (!response.isCommitted()) {
                setHeaders(response, requestId);
                Requests.writeError(response, HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "internal server error");
            }
        } finally {
            int status = response.getStatus();
            if (!(HEALTH_CHECKS.contains(path) && status == HttpServletResponse.SC_OK)) {
                var fields = new ArrayList<Object>(List.of(
                        "request_id", requestId,
                        "method", request.getMethod(),
                        "path", path,
                        "status", status,
                        "duration_ms", Math.round((System.nanoTime() - started) / 100_000.0) / 10.0));
                for (var attribute : List.of(Requests.SIGNED_IN, Requests.LOG_FIELDS)) {
                    if (request.getAttribute(attribute) instanceof Map<?, ?> extra) {
                        extra.forEach((name, value) -> {
                            fields.add(name);
                            fields.add(value);
                        });
                    }
                }
                EventLog.info("request", fields.toArray());
            }
        }
    }

    /**
     * True when the header comes more than once, whatever the case of its name. gunicorn 26.2.0 refuses a repeated
     * Content-Type with 400 before the app runs (gunicorn http/message.py:154-157, 237-240). Tomcat would use the first
     * one, so the form parser could read a body under a Content-Type Flask's stack never accepts. (A repeated Host or
     * Content-Length Tomcat refuses itself, as gunicorn does.)
     */
    static boolean repeated(HttpServletRequest request, String name) {
        var values = request.getHeaders(name);
        if (values == null || !values.hasMoreElements()) {
            return false;
        }
        values.nextElement();
        return values.hasMoreElements();
    }

    /** Also used by the /error page, in case the container reset the headers before an error dispatch. */
    static void setHeaders(HttpServletResponse response, String requestId) {
        SECURITY_HEADERS.forEach(response::setHeader);
        response.setHeader("X-Request-Id", requestId);
    }

    /**
     * The id is no secret, it only has to be different each time. UUID.randomUUID() takes the lock of one SecureRandom that
     * all requests share: next to 500 slow connections, up to 398 threads waited there, the health check too.
     */
    static String requestId(String given) {
        if (given != null && REQUEST_ID.matcher(given).matches()) {
            return given;
        }
        var random = ThreadLocalRandom.current();
        return HexFormat.of().toHexDigits(random.nextLong()) + HexFormat.of().toHexDigits(random.nextLong());
    }

    private static Throwable rootCause(Throwable error) {
        var cause = error;
        while (cause instanceof ServletException && cause.getCause() != null) {
            cause = cause.getCause();
        }
        return cause;
    }
}
