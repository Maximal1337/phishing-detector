package phishdet.web.multipart;

import java.io.IOException;
import java.io.Serial;

/**
 * Werkzeug's ClientDisconnected, a BadRequest (400): reading the request body failed, for example on a broken chunked
 * framing or a body cut short (werkzeug 3.1.9 exceptions.py:234-246, raised by LimitedStream.on_disconnect at
 * werkzeug 3.1.9 wsgi.py:499-515). The cause is the servlet's IOException.
 */
public final class ClientDisconnected extends RuntimeException {

    @Serial
    private static final long serialVersionUID = 1L;

    public ClientDisconnected(IOException cause) {
        super("the request body could not be read", cause, false, false);
    }
}
