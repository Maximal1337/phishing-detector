package phishdet.web;

import java.util.Map;

import org.springframework.boot.webmvc.error.ErrorController;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * The error page for what the container itself refuses (a request the firewall rejects, a resource that isn't there):
 * JSON as everywhere else, with the security headers set again in case the container reset them. It replaces Spring
 * Boot's BasicErrorController, which would answer with the exception's details.
 */
@RestController
public class JsonErrorController implements ErrorController {

    @RequestMapping("/error")
    public ResponseEntity<Map<String, String>> error(HttpServletRequest request, HttpServletResponse response) {
        var requestId = Requests.requestId(request);
        RequestContextFilter.setHeaders(response, requestId != null ? requestId : RequestContextFilter.requestId(null));
        var code = request.getAttribute(RequestDispatcher.ERROR_STATUS_CODE) instanceof Integer given ? given : 500;
        var status = HttpStatus.resolve(code);
        if (status == null || !status.isError()) {
            status = HttpStatus.INTERNAL_SERVER_ERROR;
        }
        var message = switch (status.value()) {
            case 404 -> "not found";
            case 405 -> "method not allowed";
            case 413 -> Requests.UPLOAD_TOO_LARGE;
            case 400 -> "bad request";
            case 500 -> "internal server error";
            default -> status.getReasonPhrase().toLowerCase(java.util.Locale.ROOT);
        };
        return ApiErrors.body(status, message);
    }
}
