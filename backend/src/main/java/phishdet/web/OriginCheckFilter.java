package phishdet.web;

import java.io.IOException;
import java.net.URI;
import java.util.Locale;
import java.util.Set;

import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Refuses cross-site browser writes with 403, before sign-in and on every path: SameSite=Strict keeps the cookies out of
 * another site's requests, and this filter also stops another site from signing a person in under its own account. A POST, PUT, PATCH or DELETE is refused when
 * <ul>
 * <li>Sec-Fetch-Site is "cross-site" or "same-site", or</li>
 * <li>an Origin header is present and its host:port differs from the Host header.</li>
 * </ul>
 * Scripts and curl send neither header, so they are not affected.
 */
public final class OriginCheckFilter extends OncePerRequestFilter {

    private static final Set<String> WRITES = Set.of("POST", "PUT", "PATCH", "DELETE");
    private static final Set<String> REFUSED_SITES = Set.of("cross-site", "same-site");

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (WRITES.contains(request.getMethod()) && crossSite(request)) {
            Requests.writeError(response, HttpServletResponse.SC_FORBIDDEN, "cross-site request refused");
            return;
        }
        chain.doFilter(request, response);
    }

    static boolean crossSite(HttpServletRequest request) {
        var site = request.getHeader("Sec-Fetch-Site");
        if (site != null && REFUSED_SITES.contains(site.trim().toLowerCase(Locale.ROOT))) {
            return true;
        }
        var origin = request.getHeader("Origin");
        return origin != null && !authority(origin).equals(hostHeader(request.getHeader("Host")));
    }

    /** host:port of an Origin, without a default port; "" when it can't be read (then it never matches Host). */
    static String authority(String origin) {
        try {
            var uri = URI.create(origin.trim());
            var host = uri.getHost();
            if (host == null || uri.getScheme() == null) {
                return "";
            }
            int port = uri.getPort();
            var scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            boolean defaultPort = port == -1 || (scheme.equals("http") && port == 80) || (scheme.equals("https") && port == 443);
            return host.toLowerCase(Locale.ROOT) + (defaultPort ? "" : ":" + port);
        } catch (IllegalArgumentException unreadable) {
            return "";
        }
    }

    private static String hostHeader(String host) {
        if (host == null) {
            return "\0"; // no Host: no Origin can match
        }
        var value = host.trim().toLowerCase(Locale.ROOT);
        return value.endsWith(":80") || value.endsWith(":443") ? value.substring(0, value.lastIndexOf(':')) : value;
    }
}
