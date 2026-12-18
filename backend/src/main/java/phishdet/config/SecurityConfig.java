package phishdet.config;

import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;

import jakarta.servlet.DispatcherType;
import phishdet.log.EventLog;
import phishdet.security.BasicAuthFilter;
import phishdet.security.EnvOperatorCredentials;
import phishdet.security.JsonAuthenticationEntryPoint;
import phishdet.security.OperatorCredentials;
import phishdet.security.SharedAccountAuthProvider;

/**
 * One stateless filter chain. Only the Basic check of today's app is kept; everything Spring Security would
 * add on its own is off: sessions, the request cache, form login, logout, CSRF tokens (there are no cookies) and its
 * header writer (RequestContextFilter sets today's four security headers on every response).
 */
@Configuration
@Profile("!migrate")
public class SecurityConfig {

    @Bean
    OperatorCredentials operatorCredentials(Env env) {
        return new EnvOperatorCredentials(env);
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, OperatorCredentials credentials) throws Exception {
        var entryPoint = new JsonAuthenticationEntryPoint();
        // Built here, not a bean: a Filter bean would also be registered as a servlet filter outside this chain.
        var basic = new BasicAuthFilter(credentials, new ProviderManager(new SharedAccountAuthProvider(credentials)),
                entryPoint);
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
                .exceptionHandling(e -> e.authenticationEntryPoint(entryPoint))
                .addFilterAt(basic, BasicAuthenticationFilter.class)
                .authorizeHttpRequests(a -> a
                        // The error page of a request that already passed (or was refused by) this chain.
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers("/healthz").permitAll() // exact path: /healthz/ still needs auth
                        .anyRequest().authenticated())
                .build();
    }

    /** At start, as today: say when auth is off, or when the credentials source already fails. */
    @Bean
    ApplicationRunner authStartupCheck(OperatorCredentials credentials) {
        return (ApplicationArguments args) -> {
            try {
                if (credentials.current().isEmpty()) {
                    EventLog.warn("auth_disabled", "reason", "no Basic auth credentials configured; local use only");
                }
            } catch (RuntimeException unavailable) { // checked again on every request, which then fails closed
                EventLog.error("auth_secret_unavailable", "error", EventLog.errorName(unavailable));
            }
        };
    }
}
