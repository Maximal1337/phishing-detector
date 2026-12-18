package phishdet.web;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import tools.jackson.databind.json.JsonMapper;

/** Request attributes shared by the filters and controllers, and the one way an error body is written. */
public final class Requests {

    /** The request id: the caller's X-Request-Id when valid, otherwise a new 32-hex id (RequestContextFilter). */
    public static final String REQUEST_ID = "phishdet.requestId";
    /** Extra fields for this request's "request" log line (verdict, score and cache_hit on scans). */
    public static final String LOG_FIELDS = "phishdet.logFields";

    public static final String UPLOAD_TOO_LARGE = "upload is larger than 1024 KB";
    public static final String TEXT_TOO_LARGE = "pasted text is larger than 500 KB";

    private static final JsonMapper JSON = JsonMapper.shared();

    private Requests() {
    }

    public static String requestId(HttpServletRequest request) {
        return request.getAttribute(REQUEST_ID) instanceof String id ? id : null;
    }

    public static void logFields(HttpServletRequest request, Map<String, Object> fields) {
        request.setAttribute(LOG_FIELDS, new LinkedHashMap<>(fields));
    }

    /** The path as Flask's request.path gives it: decoded, without the query. */
    public static String path(HttpServletRequest request) {
        var path = request.getServletPath();
        var info = request.getPathInfo();
        return info == null ? path : path + info;
    }

    /** {"error": message} with the status; the security headers were set when the request came in. */
    public static void writeError(HttpServletResponse response, int status, String message) throws IOException {
        response.resetBuffer();
        response.setStatus(status);
        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");
        response.getWriter().write(JSON.writeValueAsString(Map.of("error", message)));
        response.flushBuffer();
    }
}
