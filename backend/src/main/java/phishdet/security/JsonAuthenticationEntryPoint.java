package phishdet.security;

import java.io.IOException;

import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import phishdet.web.Requests;

/** 401 {"error":"authentication required"} with today's challenge (webapp/__init__.py:131-132). */
public final class JsonAuthenticationEntryPoint implements AuthenticationEntryPoint {

    public static final String CHALLENGE = "Basic realm=\"phishing-detector\", charset=\"UTF-8\"";

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException reason)
            throws IOException {
        response.setHeader("WWW-Authenticate", CHALLENGE);
        Requests.writeError(response, HttpServletResponse.SC_UNAUTHORIZED, "authentication required");
    }
}
