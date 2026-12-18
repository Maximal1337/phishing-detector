package phishdet.web;

import java.io.IOException;
import java.util.Locale;

import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * 413 from the Content-Length alone, before the body is read, with the limits today's app has
 * (observed on Flask on 2026-12-18, contract_tests/allowed_differences.md "Not differences"):
 * <ul>
 * <li>a multipart body of 1,048,576 bytes or more (Werkzeug's multipart parser stops at the limit itself);</li>
 * <li>any other body of more than 1,048,576 bytes (MAX_CONTENT_LENGTH).</li>
 * </ul>
 * It runs after the security chain, so a request without credentials gets 401 first, as today. Without it Tomcat
 * would drop an oversized urlencoded body (a 400) or reset the connection.
 */
public final class RequestSizeLimitFilter extends OncePerRequestFilter {

    public static final long MAX_BODY_BYTES = 1024 * 1024;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        long length = request.getContentLengthLong();
        var type = request.getContentType();
        boolean multipart = type != null && type.toLowerCase(Locale.ROOT).startsWith("multipart/");
        if (length > MAX_BODY_BYTES || (multipart && length >= MAX_BODY_BYTES)) {
            Requests.writeError(response, HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE, Requests.UPLOAD_TOO_LARGE);
            return;
        }
        chain.doFilter(request, response);
    }
}
