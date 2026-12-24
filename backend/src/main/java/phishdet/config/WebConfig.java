package phishdet.config;

import org.springframework.boot.tomcat.TomcatConnectorCustomizer;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.Ordered;
import org.springframework.http.MediaType;
import org.springframework.web.servlet.config.annotation.ContentNegotiationConfigurer;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import jakarta.servlet.MultipartConfigElement;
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
 * (application.yml). Only ScanController (forms) and JsonBody (JSON) read a body; the one parameter the API reads
 * (limit) comes from the raw query string, never through getParameter, which would make Tomcat read a form too. No
 * CharacterEncodingFilter is needed: forms and JSON are read as UTF-8 whatever charset the request names.
 */
@Configuration
@Profile("!migrate & !first-admin")
public class WebConfig implements WebMvcConfigurer {

    static final int SECURITY_ORDER = -100; // spring.security.filter.order, left at its default

    @Bean
    FilterRegistrationBean<RequestContextFilter> requestContextFilterRegistration() {
        // Before every other filter, Spring's own too.
        return registration(new RequestContextFilter(), Ordered.HIGHEST_PRECEDENCE + 1);
    }

    @Bean
    FilterRegistrationBean<OriginCheckFilter> originCheckFilterRegistration() {
        return registration(new OriginCheckFilter(), SECURITY_ORDER - 10);
    }

    @Bean
    FilterRegistrationBean<RequestSizeLimitFilter> requestSizeLimitFilterRegistration() {
        var registration = registration(new RequestSizeLimitFilter(), SECURITY_ORDER + 10);
        // Only a scan may have a large body; JsonBody keeps the account calls to 4,096 bytes itself.
        registration.addUrlPatterns("/api/scan");
        return registration;
    }

    /**
     * What Tomcat accepts as a multipart form (application.yml has the limits on the parts). Both sizes are the
     * largest it still accepts. No part is ever written to disk: one goes to a file only when it is over the threshold,
     * and that is the limit of the whole body.
     */
    @Bean
    MultipartConfigElement multipartLimits() {
        int largest = RequestSizeLimitFilter.MAX_BODY_BYTES - 1;
        return new MultipartConfigElement("", largest, largest, largest);
    }

    /**
     * Of an answer that its client doesn't read, the kernel keeps 64 KB (Linux doubles the number). Without a limit it took
     * 330 KB on a network with large packets, also for a while after Tomcat had closed the connection: 1,000 clients that
     * read nothing filled the container's memory.
     */
    @Bean
    TomcatConnectorCustomizer smallSendBuffers() {
        return connector -> connector.setProperty("socket.txBufSize", "32768");
    }

    private static <F extends jakarta.servlet.Filter> FilterRegistrationBean<F> registration(F filter, int order) {
        var registration = new FilterRegistrationBean<>(filter);
        registration.setOrder(order);
        return registration;
    }

    /**
     * Every answer has one form, whatever the Accept header asks for: JSON, unless the code names another type. Otherwise a
     * header without JSON makes Spring answer 500 after the work is done, a sign-in or a new password included.
     */
    @Override
    public void configureContentNegotiation(ContentNegotiationConfigurer configurer) {
        configurer.ignoreAcceptHeader(true).defaultContentType(MediaType.APPLICATION_JSON);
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
