package phishdet.web.multipart;

import java.io.Serial;

/** Werkzeug's RequestEntityTooLarge (a 413), with the check that raised it. */
public final class TooLarge extends RuntimeException {

    @Serial
    private static final long serialVersionUID = 1L;

    /** The check that refused the body, named as in the shared case file. */
    public enum Reason {
        /** The Content-Length is over the maximum, before anything is read. */
        CONTENT_LENGTH,
        /** The parser asked for more after the maximum was read (LimitedStream). */
        BODY,
        /** The decoder's buffer would hold more than max_form_memory_size bytes. */
        BUFFER,
        /** A field part (no file name) holds more than max_form_memory_size bytes. */
        FIELD,
        /** More than max_form_parts parts. */
        PARTS
    }

    private final Reason reason;
    private final String field;

    public TooLarge(Reason reason) {
        this(reason, null);
    }

    /** {@code field} is the name of the field part that went over the limit (FIELD only; it may be null). */
    public TooLarge(Reason reason, String field) {
        super("request entity too large: " + reason, null, false, false);
        this.reason = reason;
        this.field = field;
    }

    public Reason reason() {
        return reason;
    }

    public String field() {
        return field;
    }
}
