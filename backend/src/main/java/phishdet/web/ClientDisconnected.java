package phishdet.web;

import java.io.IOException;
import java.io.Serial;

/**
 * Reading the request body failed, for example on a broken chunked framing or a body cut short: a 400. The cause is the
 * servlet's IOException.
 */
final class ClientDisconnected extends RuntimeException {

    @Serial
    private static final long serialVersionUID = 1L;

    ClientDisconnected(IOException cause) {
        super("the request body could not be read", cause, false, false);
    }
}
