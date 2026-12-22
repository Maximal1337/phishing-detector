package phishdet.config;

import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.Ordered;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import phishdet.web.OriginCheckFilter;
import phishdet.web.RequestContextFilter;
import phishdet.web.RequestSizeLimitFilter;

/**
 * The servlet filters, in this order, and the UI's static files.
 * <ol>
 * <li>RequestContextFilter: security headers, request id, a repeated Content-Type refused, the request log line.</li>
 * <li>OriginCheckFilter: cross-site writes get 403.</li>
 * <li>Spring Security's chain (order -100, Spring Boot's default): who signed in, and what they may do.</li>
 * <li>RequestSizeLimitFilter, on POST /api/scan only: 413 from the Content-Length, after auth, so 401 comes first.</li>
 * </ol>
 * No filter reads a body before auth: Spring's FormContentFilter and Spring's multipart parsing are off
 * (application.yml). Only ScanController (forms) and JsonBody (JSON) read a body, and both read bytes; the one
 * parameter the API reads (limit) comes from the raw query string, read as Werkzeug reads it, never through
 * getParameter. So no request character encoding matters: the form parsers decode as Werkzeug does and JSON is UTF-8,
 * whatever charset the request names. (Spring Boot still registers its own UTF-8 CharacterEncodingFilter before these;
 * nothing depends on it, and every test passes without it.)
 */
@Configuration
@Profile("!migrate & !first-admin")
public class WebConfig implements WebMvcConfigurer {

    static final int SECURITY_ORDER = -100; // spring.security.filter.order, left at its default

    @Bean
    FilterRegistrationBean<RequestContextFilter> requestContextFilterRegistration() {
        // Outermost of ours; only Spring Boot's CharacterEncodingFilter (HIGHEST_PRECEDENCE) runs before it.
        return registration(new RequestContextFilter(), Ordered.HIGHEST_PRECEDENCE + 1);
    }

    @Bean
    FilterRegistrationBean<OriginCheckFilter> originCheckFilterRegistration() {
        return registration(new OriginCheckFilter(), SECURITY_ORDER - 10);
    }

    @Bean
    FilterRegistrationBean<RequestSizeLimitFilter> requestSizeLimitFilterRegistration() {
        var registration = registration(new RequestSizeLimitFilter(), SECURITY_ORDER + 10);
        // The only path whose body the app reads; the filter itself skips every method but POST.
        registration.addUrlPatterns("/api/scan");
        return registration;
    }

    private static <F extends jakarta.servlet.Filter> FilterRegistrationBean<F> registration(F filter, int order) {
        var registration = new FilterRegistrationBean<>(filter);
        registration.setOrder(order);
        return registration;
    }

    /**
     * Only /assets/** is served from the classpath (the Vite build's hashed files, copied into static/ by the image
     * build); spring.web.resources.add-mappings is off, so nothing else is.
     */
    @Override
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
        registry.addResourceHandler("/assets/**").addResourceLocations("classpath:/static/assets/");
    }
}
