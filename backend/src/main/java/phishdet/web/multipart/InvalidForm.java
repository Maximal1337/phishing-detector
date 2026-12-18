package phishdet.web.multipart;

import java.io.Serial;

/**
 * The ValueError Werkzeug raises on a multipart body it can't read, with Werkzeug's text (for example "Missing
 * Content-Disposition header"). The Flask app's form parser is silent: it then sees an empty form.
 */
public final class InvalidForm extends RuntimeException {

    @Serial
    private static final long serialVersionUID = 1L;

    public InvalidForm(String message) {
        super(message, null, false, false);
    }
}
