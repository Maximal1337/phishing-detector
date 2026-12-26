package phishdet.web;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import org.apache.catalina.connector.ClientAbortException;
import org.springframework.web.context.request.async.AsyncRequestNotUsableException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import tools.jackson.databind.json.JsonMapper;

/** Request attributes shared by the filters and controllers, and the one way an error body is written. */
public final class Requests {

    /** The request id: the caller's X-Request-Id when valid, otherwise a new 32-hex id (RequestContextFilter). */
    public static final String REQUEST_ID = "phishdet.requestId";
    /** Extra fields for this request's "request" log line (verdict, score and cache_hit on scans). */
    public static final String LOG_FIELDS = "phishdet.logFields";

    /** Who is signed in, for the same log line: the organisation and Cognito's id, never the name. */
    static final String SIGNED_IN = "phishdet.signedIn";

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

    public static void signedIn(HttpServletRequest request, String org, String sub) {
        var fields = new LinkedHashMap<String, Object>();
        fields.put("org", org);
        fields.put("user_sub", sub);
        request.setAttribute(SIGNED_IN, fields);
    }

    /** The Content-Type without its parameters, in lower case; "" when there is none. */
    static String mimetype(HttpServletRequest request) {
        var type = request.getContentType();
        return type == null ? "" : type.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
    }

    /** The paths that hold data; every other one is a health check, the UI's own files, or nothing. */
    public static boolean isApi(String path) {
        return path.equals("/api") || path.startsWith("/api/");
    }

    /** The path as Flask's request.path gives it: decoded, without the query. */
    public static String path(HttpServletRequest request) {
        var path = request.getServletPath();
        var info = request.getPathInfo();
        return info == null ? path : path + info;
    }

    /**
     * The answer could not be written because the client has closed the connection: Tomcat's exception, or Spring's for
     * the same, also inside another one. That is no error of the app and gets no error line. Only these two types: a
     * broken connection to the detector, the database or the cache has others.
     */
    static boolean clientGone(Throwable error) {
        for (var cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof ClientAbortException || cause instanceof AsyncRequestNotUsableException) {
                return true;
            }
        }
        return false;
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
