package phishdet.web;

import java.util.Map;

import org.springframework.boot.webmvc.error.ErrorController;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * The error page for errors that reach the app but no controller (a request the firewall rejects, a TRACE, a failed
 * body read): JSON like the app's other errors, with the security headers set again in case the container reset them.
 * What Tomcat refuses while it reads the request's head (a repeated Host, for example) never gets here: it has
 * Tomcat's own 400 page. This class replaces Spring Boot's BasicErrorController, which would answer with the
 * exception's details. A request sent to /error itself (not an error dispatch) is 404 like any unknown path.
 */
@RestController
public class JsonErrorController implements ErrorController {

    // Every method named, OPTIONS included: a mapping without methods doesn't match OPTIONS, and Spring would answer it
    // with 200 and an Allow header instead of the 404 below.
    @RequestMapping(value = "/error", method = { RequestMethod.GET, RequestMethod.HEAD, RequestMethod.POST,
            RequestMethod.PUT, RequestMethod.PATCH, RequestMethod.DELETE, RequestMethod.OPTIONS, RequestMethod.TRACE })
    public ResponseEntity<Map<String, String>> error(HttpServletRequest request, HttpServletResponse response) {
        if (request.getDispatcherType() != DispatcherType.ERROR) {
            return ApiErrors.body(HttpStatus.NOT_FOUND, "not found");
        }
        var requestId = Requests.requestId(request);
        RequestContextFilter.setHeaders(response, requestId != null ? requestId : RequestContextFilter.requestId(null));
        var code = request.getAttribute(RequestDispatcher.ERROR_STATUS_CODE) instanceof Integer given ? given : 500;
        var status = HttpStatus.resolve(code);
        if (status == null || !status.isError()) {
            status = HttpStatus.INTERNAL_SERVER_ERROR;
        }
        var message = switch (status.value()) {
            case 403 -> "not allowed"; // Spring Security's answer to a signed-in person without the right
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
