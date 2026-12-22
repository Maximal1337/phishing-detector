package phishdet.testing;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

/** A server on this machine that takes a connection and then never finishes its answer. */
public final class StuckServer implements AutoCloseable {

    public enum Behaviour {
        SAYS_NOTHING,
        /** The head at once, then a byte of the body every 0.4 s: a read timeout starts again with each byte. */
        BYTE_BY_BYTE
    }

    public final AtomicInteger requests = new AtomicInteger();
    private final ServerSocket server;

    public StuckServer(Behaviour behaviour) {
        try {
            server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        } catch (IOException failed) {
            throw new UncheckedIOException(failed);
        }
        Thread.ofVirtual().start(() -> {
            while (!server.isClosed()) {
                try {
                    var connection = server.accept();
                    requests.incrementAndGet();
                    Thread.ofVirtual().start(() -> answer(connection, behaviour));
                } catch (IOException closed) {
                    return;
                }
            }
        });
    }

    public String url() {
        return "http://127.0.0.1:" + server.getLocalPort();
    }

    private static void answer(Socket connection, Behaviour behaviour) {
        try (connection) {
            var out = connection.getOutputStream();
            if (behaviour == Behaviour.BYTE_BY_BYTE) {
                out.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            }
            for (int i = 0; i < 100; i++) {
                Thread.sleep(400);
                if (behaviour == Behaviour.BYTE_BY_BYTE) {
                    out.write(' ');
                }
            }
        } catch (IOException | InterruptedException gone) {
            // the client closed the connection
        }
    }

    @Override
    public void close() throws IOException {
        server.close();
    }
}
