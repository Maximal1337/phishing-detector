package phishdet.web;

import java.util.Map;
import java.util.stream.Collectors;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.NoHandlerFoundException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import jakarta.servlet.http.HttpServletRequest;
import phishdet.account.IdpException;
import phishdet.account.IdpException.IdpBusy;
import phishdet.account.KeysUnavailable;
import phishdet.detector.DetectorException;
import phishdet.log.EventLog;
import phishdet.scan.ScanService;

/**
 * Every error body the app writes is {"error": "..."}: 404, 405 and 500 too, never a server's HTML page. No body ever
 * repeats an exception's message.
 */
@RestControllerAdvice
public class ApiErrors {

    private static final String SIGN_IN_UNAVAILABLE = "the sign-in service is unavailable, try again in a minute";

    @ExceptionHandler({NoHandlerFoundException.class, NoResourceFoundException.class})
    ResponseEntity<Map<String, String>> notFound() {
        return body(HttpStatus.NOT_FOUND, "not found");
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    ResponseEntity<Map<String, String>> methodNotAllowed(HttpRequestMethodNotSupportedException error) {
        var response = body(HttpStatus.METHOD_NOT_ALLOWED, "method not allowed");
        var allowed = error.getSupportedHttpMethods();
        if (allowed == null || allowed.isEmpty()) {
            return response;
        }
        var headers = new HttpHeaders();
        headers.set(HttpHeaders.ALLOW, allowed.stream().map(Object::toString).sorted().collect(Collectors.joining(", ")));
        return ResponseEntity.status(HttpStatus.METHOD_NOT_ALLOWED).headers(headers)
                .contentType(MediaType.APPLICATION_JSON).body(response.getBody());
    }

    /**
     * Reading the request body failed (a broken chunked framing, a body cut short): a 400 without an error line. Tomcat
     * has already marked the response as a 400 when the read failed, so it answers through the /error page
     * (JsonErrorController), with this same body; without this handler the catch-all below would add a false
     * unhandled_error line. A client that is gone altogether can't be answered: that ends in the catch-all, which writes
     * no line for it either.
     */
    @ExceptionHandler(ClientDisconnected.class)
    ResponseEntity<Map<String, String>> clientDisconnected() {
        return body(HttpStatus.BAD_REQUEST, "bad request");
    }

    /** The body of an account call can't be used. */
    @ExceptionHandler(JsonBody.Unusable.class)
    ResponseEntity<Map<String, String>> unusableBody(JsonBody.Unusable error) {
        return body(error.status, error.getMessage());
    }

    @ExceptionHandler(IdpBusy.class)
    ResponseEntity<Map<String, String>> signInBusy() {
        return signInBusy(HttpStatus.SERVICE_UNAVAILABLE);
    }

    /** Only a throttling by Cognito has a log line; our own limits don't, or a flood would fill the log. */
    public static ResponseEntity<Map<String, String>> signInBusy(HttpStatus status) {
        return retryLater(status, 2, "sign-in is busy, try again in a few seconds");
    }

    /**
     * Cognito, or its keys, can't be used now. The log says why, but not once for every request: CognitoKeys writes a line
     * for each fetch. A refusal that no controller answers itself lands here too: it is never the caller's own password.
     */
    @ExceptionHandler(IdpException.class)
    ResponseEntity<Map<String, String>> signInUnavailable() {
        return body(HttpStatus.SERVICE_UNAVAILABLE, SIGN_IN_UNAVAILABLE);
    }

    @ExceptionHandler(KeysUnavailable.class)
    ResponseEntity<Map<String, String>> keysUnavailable(KeysUnavailable error) {
        return error.fetchesUsedUp() ? retryLater(HttpStatus.SERVICE_UNAVAILABLE, 30, SIGN_IN_UNAVAILABLE) : signInUnavailable();
    }

    @ExceptionHandler(DetectorException.Unavailable.class)
    ResponseEntity<Map<String, String>> detectorUnavailable(DetectorException.Unavailable error, HttpServletRequest request) {
        EventLog.error("detector_unavailable", "reason", error.reason(), "error", error.error(),
                "request_id", Requests.requestId(request));
        return body(HttpStatus.SERVICE_UNAVAILABLE, "the analysis service is unavailable");
    }

    @ExceptionHandler(DetectorException.AnalysisFailed.class)
    ResponseEntity<Map<String, String>> analysisFailed(DetectorException.AnalysisFailed error, HttpServletRequest request) {
        EventLog.error("analysis_failed", "error", error.errorClass(), "request_id", Requests.requestId(request));
        return body(HttpStatus.INTERNAL_SERVER_ERROR, "the analysis failed");
    }

    @ExceptionHandler(ScanService.ShaMismatch.class)
    ResponseEntity<Map<String, String>> shaMismatch(HttpServletRequest request) {
        EventLog.error("sha_mismatch", "request_id", Requests.requestId(request));
        return body(HttpStatus.INTERNAL_SERVER_ERROR, "internal server error");
    }

    /** Everything else is an error of the app, except that the client has closed the connection. */
    @ExceptionHandler(Exception.class)
    ResponseEntity<Map<String, String>> unhandled(Exception error, HttpServletRequest request) {
        if (Requests.clientGone(error)) {
            return null; // Spring writes nothing then
        }
        EventLog.error("unhandled_error", "error", EventLog.errorName(error), "request_id", Requests.requestId(request));
        return body(HttpStatus.INTERNAL_SERVER_ERROR, "internal server error");
    }

    private static ResponseEntity<Map<String, String>> retryLater(HttpStatus status, int seconds, String message) {
        return ResponseEntity.status(status).header(HttpHeaders.RETRY_AFTER, String.valueOf(seconds))
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("error", message));
    }

    public static ResponseEntity<Map<String, String>> body(HttpStatus status, String message) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(Map.of("error", message));
    }
}
