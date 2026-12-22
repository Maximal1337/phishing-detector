package phishdet.account;

import java.io.IOException;

import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import phishdet.web.Requests;

/** 401 as JSON, without a WWW-Authenticate header: a Basic challenge would open the browser's own password box. */
public final class JsonAuthenticationEntryPoint implements AuthenticationEntryPoint {

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException reason)
            throws IOException {
        Requests.writeError(response, HttpServletResponse.SC_UNAUTHORIZED, "authentication required");
    }
}
