package phishdet.web;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import phishdet.log.EventLog;

/**
 * The first filter after the UTF-8 one. It
 * <ul>
 * <li>sets today's four security headers (webapp/__init__.py:37-42) and X-Request-Id before anything else runs, so
 * 401, 403, 404, 405, 413 and 5xx carry them too;</li>
 * <li>keeps a caller's X-Request-Id only if it matches {@code ^[A-Za-z0-9._-]{1,64}$}, and otherwise makes a new
 * 32-hex id like uuid4().hex (difference 6);</li>
 * <li>times the request and writes its "request" log line; a 200 on /healthz isn't logged (:139-140);</li>
 * <li>turns an exception nothing else handled into a JSON 500 and an {@code unhandled_error} line.</li>
 * </ul>
 */
public final class RequestContextFilter extends OncePerRequestFilter {

    public static final Map<String, String> SECURITY_HEADERS = Map.of(
            "Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options", "nosniff",
            "Referrer-Policy", "no-referrer",
            "Cache-Control", "no-store");

    private static final Pattern REQUEST_ID = Pattern.compile("[A-Za-z0-9._-]{1,64}");

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        var requestId = requestId(request.getHeader("X-Request-Id"));
        request.setAttribute(Requests.REQUEST_ID, requestId);
        setHeaders(response, requestId);
        var path = Requests.path(request);
        long started = System.nanoTime();
        try {
            chain.doFilter(request, response);
        } catch (IOException | ServletException | RuntimeException unhandled) {
            EventLog.error("unhandled_error", "error", EventLog.errorName(rootCause(unhandled)), "request_id", requestId);
            if (!response.isCommitted()) {
                setHeaders(response, requestId);
                Requests.writeError(response, HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "internal server error");
            }
        } finally {
            int status = response.getStatus();
            if (!("/healthz".equals(path) && status == HttpServletResponse.SC_OK)) {
                var fields = new ArrayList<Object>(List.of(
                        "request_id", requestId,
                        "method", request.getMethod(),
                        "path", path,
                        "status", status,
                        "duration_ms", Math.round((System.nanoTime() - started) / 100_000.0) / 10.0));
                if (request.getAttribute(Requests.LOG_FIELDS) instanceof Map<?, ?> extra) {
                    extra.forEach((name, value) -> {
                        fields.add(name);
                        fields.add(value);
                    });
                }
                EventLog.info("request", fields.toArray());
            }
        }
    }

    /** Also used by the /error page, in case the container reset the headers before an error dispatch. */
    static void setHeaders(HttpServletResponse response, String requestId) {
        SECURITY_HEADERS.forEach(response::setHeader);
        response.setHeader("X-Request-Id", requestId);
    }

    static String requestId(String given) {
        return given != null && REQUEST_ID.matcher(given).matches() ? given : UUID.randomUUID().toString().replace("-", "");
    }

    private static Throwable rootCause(Throwable error) {
        var cause = error;
        while (cause instanceof ServletException && cause.getCause() != null) {
            cause = cause.getCause();
        }
        return cause;
    }
}
