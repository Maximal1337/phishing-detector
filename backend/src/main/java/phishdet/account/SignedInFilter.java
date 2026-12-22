package phishdet.account;

import java.io.IOException;
import java.util.Optional;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerExceptionResolver;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import phishdet.account.TokenVerifier.SignedIn;
import phishdet.web.Requests;

/**
 * The sign-in step of the security chain, for every path under /api/: it says who the request comes from, by its
 * cookies, and refreshes a stale access token. SecurityConfig then decides what that person may do; without a person
 * the answer is 401. POST and DELETE /api/session read the cookies themselves (SessionController).
 *
 * <p>Cookies that can't work any more are cleared. While Cognito or its keys can't be reached they are kept, and the
 * answer is 503: nobody is signed out by an outage, and nobody gets in unchecked.
 */
public final class SignedInFilter extends OncePerRequestFilter {

    private final Cognito cognito;
    private final Sessions sessions;
    private final SessionCookies cookies;
    private final HandlerExceptionResolver errors;

    /** {@code errors} answers with ApiErrors, which otherwise sees only the controllers' exceptions. */
    public SignedInFilter(Cognito cognito, Sessions sessions, SessionCookies cookies, HandlerExceptionResolver errors) {
        this.cognito = cognito;
        this.sessions = sessions;
        this.cookies = cookies;
        this.errors = errors;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        var path = Requests.path(request);
        return !Requests.isApi(path)
                || path.equals("/api/session") && (request.getMethod().equals("POST") || request.getMethod().equals("DELETE"));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        try {
            person(request, response).ifPresent(person -> {
                SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated(
                        person, null, AuthorityUtils.createAuthorityList(person.role().authorities())));
                Requests.signedIn(request, person.org(), person.sub());
            });
        } catch (IdpException | KeysUnavailable unavailable) {
            errors.resolveException(request, response, null, unavailable);
            return;
        }
        chain.doFilter(request, response);
    }

    private Optional<Account> person(HttpServletRequest request, HttpServletResponse response) throws KeysUnavailable {
        if (sessions.current(request) instanceof SignedIn person) {
            if (person.fresh()) {
                return Optional.of(person.account());
            }
            if (cookies.sent(request, SessionCookies.REFRESH)) {
                try (var calls = cognito.forSignedIn(Requests.requestId(request))) {
                    var refreshed = sessions.refresh(request, response, person, calls);
                    if (refreshed.isPresent()) {
                        return refreshed;
                    }
                }
            }
        }
        if (cookies.sent(request, SessionCookies.ACCESS) || cookies.sent(request, SessionCookies.REFRESH)) {
            cookies.clear(response);
        }
        return Optional.empty();
    }
}
