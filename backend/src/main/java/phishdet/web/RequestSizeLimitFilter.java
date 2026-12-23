package phishdet.web;

import java.io.IOException;

import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * 413 from the Content-Length alone, before the body is read: more than 1,048,576 bytes, for every Content-Type, none
 * included. A multipart body of exactly 1,048,576 bytes is 413 too; that one comes from Tomcat's multipart limit
 * (config/WebConfig).
 *
 * <p>Only POST /api/scan is checked (config/WebConfig maps the filter to that path), because it is the only request
 * with a large body: the account calls read at most 4 KB themselves (JsonBody), and every other path reads none.
 *
 * <p>It runs after the security chain, so a request without credentials gets 401 first. A chunked body has
 * no Content-Length: its form is refused while it is read, over the same limit (ScanController an urlencoded one, Tomcat
 * a multipart one).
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
