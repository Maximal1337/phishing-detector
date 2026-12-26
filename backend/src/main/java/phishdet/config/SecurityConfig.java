package phishdet.config;

import java.io.IOException;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerExceptionResolver;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import phishdet.account.Cognito;
import phishdet.account.JsonAuthenticationEntryPoint;
import phishdet.account.SessionCookies;
import phishdet.account.Sessions;
import phishdet.account.SignedInFilter;
import phishdet.log.EventLog;
import phishdet.web.Requests;

/**
 * Who may do what, in one place. Who somebody is comes from SignedInFilter; everything Spring Security would add on its
 * own is off: sessions, the request cache, form login, logout and its header writer (RequestContextFilter sets the four
 * security headers on every response). There are no CSRF tokens: SameSite=Strict cookies, OriginCheckFilter and
 * JSON-only account calls stop writes from other sites.
 */
@Configuration
@Profile("!migrate & !first-admin")
public class SecurityConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, Env env, ObjectProvider<Cognito> cognito,
            ObjectProvider<Sessions> sessions, ObjectProvider<SessionCookies> cookies,
            @Qualifier("handlerExceptionResolver") HandlerExceptionResolver errors) throws Exception {
        // Built here, not a bean: a Filter bean would also be registered as a servlet filter outside this chain.
        Filter signedIn;
        if (CognitoConfig.isConfigured(env)) {
            signedIn = new SignedInFilter(cognito.getObject(), sessions.getObject(), cookies.getObject(), errors);
        } else {
            EventLog.warn("sign_in_not_configured", "reason", "no COGNITO_* settings: every /api/ path answers 503");
            signedIn = new NotConfigured();
        }
        return http
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .securityContext(c -> c.securityContextRepository(new RequestAttributeSecurityContextRepository()))
                .requestCache(AbstractHttpConfigurer::disable)
                .csrf(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .anonymous(AbstractHttpConfigurer::disable)
                .headers(AbstractHttpConfigurer::disable)
                .exceptionHandling(e -> e.authenticationEntryPoint(new JsonAuthenticationEntryPoint()))
                .addFilterAt(signedIn, BasicAuthenticationFilter.class)
                .authorizeHttpRequests(a -> a
                        .requestMatchers(HttpMethod.POST, "/api/session").permitAll()
                        .requestMatchers(HttpMethod.DELETE, "/api/session").permitAll() // sign-out always clears the cookies
                        .requestMatchers("/api/session/**").authenticated()
                        .requestMatchers("/api/users/**").hasRole("ADMIN")
                        .requestMatchers("/api/**").hasRole("EMPLOYEE") // a new endpoint under /api/ is closed by default
                        .anyRequest().permitAll()) // the health checks and the page's own files: no data
                .build();
    }

    /** Without the sign-in settings nobody can be known, so the API is closed: it never runs without sign-in. */
    private static final class NotConfigured extends OncePerRequestFilter {
        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            if (Requests.isApi(Requests.path(request))) {
                Requests.writeError(response, HttpServletResponse.SC_SERVICE_UNAVAILABLE, "sign-in is not configured");
            } else {
                chain.doFilter(request, response);
            }
        }
    }
}
