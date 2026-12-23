package phishdet.web;

import java.io.IOException;
import java.io.Serial;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.List;

import org.apache.tomcat.util.http.InvalidParameterException;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.Part;

/**
 * The scanned bytes of a multipart form. Tomcat reads the form, under the limits in config/WebConfig and
 * application.yml, and only when this class asks for its parts: no other request's body is ever parsed.
 */
@Component
@Profile("!migrate & !first-admin")
public class ScanForm {

    /** The form is over one of the limits: a 413 with this message. */
    public static final class TooLarge extends Exception {

        @Serial
        private static final long serialVersionUID = 1L;

        TooLarge(String message) {
            super(message, null, false, false);
        }
    }

    /**
     * The first "email" part with a file name, if that name isn't empty (no file chosen gives an empty one), otherwise
     * the first "text" field, otherwise nothing. A file's bytes are taken as they are; text must be UTF-8, and every
     * byte that isn't becomes U+FFFD, whatever charset the part names.
     */
    public byte[] input(HttpServletRequest request) throws TooLarge, IOException {
        Part email = null;
        Part text = null;
        for (var part : parts(request)) {
            boolean file = part.getSubmittedFileName() != null; // null: no file name at all, so a plain field
            if (!file && part.getSize() > ScanInput.MAX_TEXT_FIELD_BYTES) {
                throw new TooLarge("text".equals(part.getName()) ? Requests.TEXT_TOO_LARGE : Requests.UPLOAD_TOO_LARGE);
            }
            if (file && email == null && "email".equals(part.getName())) {
                email = part;
            } else if (!file && text == null && "text".equals(part.getName())) {
                text = part;
            }
        }
        if (email != null && !email.getSubmittedFileName().isEmpty()) {
            return bytes(email);
        }
        return text == null ? new byte[0] : new String(bytes(text), StandardCharsets.UTF_8).getBytes(StandardCharsets.UTF_8);
    }

    /**
     * The form's parts, none when Tomcat can't read it. For a malformed form Tomcat throws checked and unchecked
     * exceptions alike (NullPointerException too), and none of them may become a 500. When it was the connection that
     * failed, Tomcat has already made the answer a 400 itself.
     */
    private static Collection<Part> parts(HttpServletRequest request) throws TooLarge {
        try {
            request.setCharacterEncoding(StandardCharsets.UTF_8); // for the parts' headers, whatever charset the request names
            return request.getParts();
        } catch (IOException | ServletException | RuntimeException unreadable) {
            if (unreadable instanceof InvalidParameterException limit
                    && limit.getErrorCode() == HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE) {
                throw new TooLarge(Requests.UPLOAD_TOO_LARGE); // the body, a part's headers, or the number of parts
            }
            return List.of();
        }
    }

    private static byte[] bytes(Part part) throws IOException {
        try (var in = part.getInputStream()) {
            return in.readAllBytes();
        }
    }
}
