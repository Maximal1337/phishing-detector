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
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.MultipartException;
import org.springframework.web.servlet.NoHandlerFoundException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import jakarta.servlet.http.HttpServletRequest;
import phishdet.detector.DetectorException;
import phishdet.log.EventLog;
import phishdet.scan.ScanService;

/**
 * Every error body is {"error": "..."}: 404, 405 and 500 too, which are Werkzeug HTML pages today (difference 1). No
 * body ever repeats an exception's message.
 */
@RestControllerAdvice
public class ApiErrors {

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

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    ResponseEntity<Map<String, String>> tooLarge() {
        return body(HttpStatus.CONTENT_TOO_LARGE, Requests.UPLOAD_TOO_LARGE);
    }

    /**
     * More than server.tomcat.max-part-count parts is 413 (difference 5). Any other unreadable multipart body is an
     * empty form, as Werkzeug's parser treats it (it drops a form it can't parse), so 400 with the empty-input message.
     */
    @ExceptionHandler(MultipartException.class)
    ResponseEntity<Map<String, String>> unreadableMultipart(MultipartException error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause.getClass().getSimpleName().equals("FileCountLimitExceededException")) {
                return body(HttpStatus.CONTENT_TOO_LARGE, Requests.UPLOAD_TOO_LARGE);
            }
        }
        return body(HttpStatus.BAD_REQUEST, ScanController.EMPTY_INPUT);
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

    @ExceptionHandler(Exception.class)
    ResponseEntity<Map<String, String>> unhandled(Exception error, HttpServletRequest request) {
        EventLog.error("unhandled_error", "error", EventLog.errorName(error), "request_id", Requests.requestId(request));
        return body(HttpStatus.INTERNAL_SERVER_ERROR, "internal server error");
    }

    static ResponseEntity<Map<String, String>> body(HttpStatus status, String message) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(Map.of("error", message));
    }
}
