package phishdet.web;

import java.io.IOException;

import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * 413 from the Content-Length alone, before the body is read: more than 1,048,576 bytes (Flask's MAX_CONTENT_LENGTH),
 * for every Content-Type, none included, as Werkzeug's get_input_stream refuses it (werkzeug 3.1.9 wsgi.py:187-189).
 * A multipart body of exactly 1,048,576 bytes is 413 too; that one comes from the multipart parser's
 * LimitedStream (phishdet.web.multipart), which, as Werkzeug's, reads once more after the limit and refuses then.
 *
 * <p>Only POST /api/scan is checked (config/WebConfig maps the filter to that path), because it is the only request
 * with a large body: the account calls read at most 4 KB themselves (JsonBody), and every other path reads none.
 *
 * <p>It runs after the security chain, so a request without credentials gets 401 first. A chunked body has
 * no Content-Length: ScanController refuses its form over the same limit while reading it (a multipart one through
 * LimitedStream).
 */
public final class RequestSizeLimitFilter extends OncePerRequestFilter {

    public static final int MAX_BODY_BYTES = 1024 * 1024;

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !"POST".equals(request.getMethod()); // PUT /api/scan is 405 without reading the body
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (request.getContentLengthLong() > MAX_BODY_BYTES) {
            Requests.writeError(response, HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE, Requests.UPLOAD_TOO_LARGE);
            return;
        }
        chain.doFilter(request, response);
    }
}
