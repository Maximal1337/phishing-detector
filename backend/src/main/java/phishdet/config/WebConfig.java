package phishdet.config;

import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.Ordered;
import org.springframework.web.filter.CharacterEncodingFilter;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import phishdet.web.OriginCheckFilter;
import phishdet.web.RequestContextFilter;
import phishdet.web.RequestSizeLimitFilter;

/**
 * The servlet filters, in this order, and the UI's static files.
 * <ol>
 * <li>UTF-8 request decoding, before anything reads a parameter.</li>
 * <li>RequestContextFilter: security headers, request id, the request log line.</li>
 * <li>OriginCheckFilter: cross-site writes get 403.</li>
 * <li>Spring Security's chain (order -100, Spring Boot's default): /healthz open, Basic auth for everything else.</li>
 * <li>RequestSizeLimitFilter: 413 from the Content-Length, after auth, so 401 comes first as today.</li>
 * </ol>
 */
@Configuration
@Profile("!migrate")
public class WebConfig implements WebMvcConfigurer {

    static final int SECURITY_ORDER = -100; // spring.security.filter.order, left at its default

    @Bean
    FilterRegistrationBean<CharacterEncodingFilter> utf8RequestFilter() {
        // Werkzeug reads form text as UTF-8 whatever the request says; Tomcat's default would be ISO-8859-1.
        var filter = new CharacterEncodingFilter("UTF-8", true, false);
        return registration(filter, Ordered.HIGHEST_PRECEDENCE);
    }

    @Bean
    FilterRegistrationBean<RequestContextFilter> requestContextFilterRegistration() {
        return registration(new RequestContextFilter(), Ordered.HIGHEST_PRECEDENCE + 1);
    }

    @Bean
    FilterRegistrationBean<OriginCheckFilter> originCheckFilterRegistration() {
        return registration(new OriginCheckFilter(), SECURITY_ORDER - 10);
    }

    @Bean
    FilterRegistrationBean<RequestSizeLimitFilter> requestSizeLimitFilterRegistration() {
        return registration(new RequestSizeLimitFilter(), SECURITY_ORDER + 10);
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
