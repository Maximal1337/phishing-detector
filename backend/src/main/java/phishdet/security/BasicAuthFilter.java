package phishdet.security;

import java.io.IOException;
import java.util.List;
import java.util.Optional;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import phishdet.log.EventLog;
import phishdet.web.Requests;

/**
 * The Basic-auth step of the security chain, in today's order (webapp/__init__.py:119-133): {@code /healthz} by exact
 * path needs nothing; for every other path, known or not, the credentials source is asked first (a failure is a
 * fail-closed 503), then the header is checked, so 401 comes before 404 and 405.
 *
 * <p>The source is read once per request, so a rotated secret is seen on the next request, and the value read here is
 * the one the header is compared with (SharedAccountAuthProvider.Attempt).
 */
public final class BasicAuthFilter extends OncePerRequestFilter {

    private final OperatorCredentials credentials;
    private final AuthenticationManager authenticationManager;
    private final JsonAuthenticationEntryPoint entryPoint;

    public BasicAuthFilter(OperatorCredentials credentials, AuthenticationManager authenticationManager,
            JsonAuthenticationEntryPoint entryPoint) {
        this.credentials = credentials;
        this.authenticationManager = authenticationManager;
        this.entryPoint = entryPoint;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if ("/healthz".equals(Requests.path(request))) {
            chain.doFilter(request, response);
            return;
        }
        Optional<OperatorCredentials.BasicCredentials> expected;
        try {
            expected = credentials.current();
        } catch (RuntimeException unavailable) { // fail closed: no credentials, no access
            EventLog.error("auth_secret_unavailable", "error", EventLog.errorName(unavailable),
                    "request_id", Requests.requestId(request));
            Requests.writeError(response, HttpServletResponse.SC_SERVICE_UNAVAILABLE, "authentication is unavailable");
            return;
        }
        var context = SecurityContextHolder.getContextHolderStrategy();
        if (expected.isEmpty()) { // local runs without credentials: everything is open, as today
            context.getContext().setAuthentication(
                    UsernamePasswordAuthenticationToken.authenticated("auth-disabled", null, List.of()));
            chain.doFilter(request, response);
            return;
        }
        try {
            var given = BasicHeader.parse(request.getHeader("Authorization"))
                    .orElseThrow(() -> new BadCredentialsException("no readable Basic credentials"));
            var result = authenticationManager.authenticate(new SharedAccountAuthProvider.Attempt(given, expected.get()));
            context.getContext().setAuthentication(result);
        } catch (AuthenticationException refused) {
            context.clearContext();
            entryPoint.commence(request, response, refused);
            return;
        }
        chain.doFilter(request, response);
    }
}
