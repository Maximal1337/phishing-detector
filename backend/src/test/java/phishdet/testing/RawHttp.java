package phishdet.testing;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * HTTP/1.1 over a plain socket, for what java.net.http can't send: a chunked body, a 64 MiB body made on the fly (never
 * held in memory), or a body the server answers before reading. One request per connection.
 */
public final class RawHttp {

    public static final long MIB = 1024 * 1024;

    private static final int BLOCK = 64 * 1024;
    private static final int READ_TIMEOUT_MILLIS = 30_000;
    private static final int HELD = 100;

    /** How the body's length is told: a Content-Length header, or Transfer-Encoding: chunked. */
    public enum Framing {
        CONTENT_LENGTH, CHUNKED
    }

    /** The answer; status -1 when the connection closed (or was reset) before a status line came. */
    public record Answer(int status, Map<String, String> headers, byte[] body) {
        public String header(String name) {
            return headers.get(name.toLowerCase(Locale.ROOT));
        }

        public JsonNode json() {
            return JsonMapper.shared().readTree(body);
        }
    }

    /** A body of {@code length} bytes: {@code prefix}, then {@code filler} up to the length. */
    public record Body(byte[] prefix, byte filler, long length) {
        public static Body of(byte[] bytes) {
            return new Body(bytes, (byte) 0, bytes.length);
        }

        public static Body repeat(String prefix, char filler, long length) {
            return new Body(prefix.getBytes(StandardCharsets.UTF_8), (byte) filler, length);
        }

        private void fill(byte[] block, long offset, int count) {
            for (int i = 0; i < count; i++) {
                long at = offset + i;
                block[i] = at < prefix.length ? prefix[(int) at] : filler;
            }
        }
    }

    private final int port;

    public RawHttp(int port) {
        this.port = port;
    }

    /**
     * Sends the head, then the body from a second thread while this one reads the answer, so a server that answers
     * before it has read everything never blocks the test. Write errors (the server closed) are ignored.
     */
    public Answer send(String method, String path, Map<String, String> headers, Body body, Framing framing) {
        return exchange(method, path, headers, body, framing, false);
    }

    /**
     * Sends only the head and reads the whole answer before any byte of the body is sent: a server that read the body
     * first would never answer (the read times out). Then the body is sent, and write errors are ignored.
     */
    public Answer answerBeforeBody(String method, String path, Map<String, String> headers, Body body, Framing framing) {
        return exchange(method, path, headers, body, framing, true);
    }

    /**
     * Sends {@code request} exactly as given (the head with its own Host header, then any body, even with broken
     * framing). With {@code endInput} the client then shuts its side down, as one that stops sending does; the answer
     * is still read.
     */
    public Answer sendBytes(byte[] request, boolean endInput) {
        try (var socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
            socket.setSoTimeout(READ_TIMEOUT_MILLIS);
            var out = socket.getOutputStream();
            out.write(request);
            out.flush();
            if (endInput) {
                socket.shutdownOutput();
            }
            return read(new BufferedInputStream(socket.getInputStream()));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Sends {@code head} (its last line must be "Expect: 100-continue"), waits until the server has read it, sends
     * {@code body} and resets the connection (RST), as a client that is killed or loses its network does.
     */
    public void reset(String head, String body) {
        try (var socket = begin(head)) {
            socket.getOutputStream().write(body.getBytes(StandardCharsets.UTF_8));
            socket.setSoLinger(true, 0); // close() then sends RST instead of FIN
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Sends {@code bodies} at the same time, each after its own head (without the Content-Length) on a connection of its
     * own. Their last bytes, a form's closing boundary among them, are sent when the server works on all the requests, so
     * these overlap however slow the machine is.
     */
    public List<Answer> sendTogether(List<String> heads, List<byte[]> bodies) {
        var sockets = new ArrayList<Socket>();
        try {
            for (int i = 0; i < bodies.size(); i++) {
                sockets.add(begin(heads.get(i) + "\r\nContent-Length: " + bodies.get(i).length + "\r\nExpect: 100-continue"));
            }
            for (int i = 0; i < bodies.size(); i++) {
                sockets.get(i).getOutputStream().write(bodies.get(i), 0, bodies.get(i).length - HELD);
            }
            for (int i = 0; i < bodies.size(); i++) {
                sockets.get(i).getOutputStream().write(bodies.get(i), bodies.get(i).length - HELD, HELD);
            }
            var answers = new ArrayList<Answer>();
            for (var socket : sockets) {
                socket.setSoTimeout(10 * READ_TIMEOUT_MILLIS); // the last one waits for all the others' work
                answers.add(read(new BufferedInputStream(socket.getInputStream())));
            }
            return answers;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        } finally {
            sockets.forEach(RawHttp::closeQuietly);
        }
    }

    /**
     * A connection whose request the server has begun to work on: it has answered {@code head} (its last line must be
     * "Expect: 100-continue") with 100 Continue. Tomcat sends that before the first filter runs. The body is the caller's
     * to send.
     */
    public Socket begin(String head) throws IOException {
        var socket = new Socket(InetAddress.getLoopbackAddress(), port);
        try {
            socket.setSoTimeout(READ_TIMEOUT_MILLIS);
            socket.getOutputStream().write((head + "\r\n\r\n").getBytes(StandardCharsets.UTF_8));
            if (!line(socket.getInputStream()).startsWith("HTTP/1.1 100") || !line(socket.getInputStream()).isEmpty()) {
                throw new IOException("no 100 Continue");
            }
            return socket;
        } catch (IOException e) {
            socket.close();
            throw e;
        }
    }

    /** The answer on a connection from {@link #begin}. */
    public static Answer answer(Socket socket) throws IOException {
        return read(new BufferedInputStream(socket.getInputStream()));
    }

    /** Sends {@code requests}, the last one with "Connection: close", and returns everything the server answers. */
    public String sendForAll(byte[] requests) {
        try (var socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
            socket.setSoTimeout(READ_TIMEOUT_MILLIS);
            socket.getOutputStream().write(requests);
            return new String(socket.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** "Host: 127.0.0.1:port", the Host header this client sends. */
    public String host() {
        return "Host: 127.0.0.1:" + port;
    }

    private Answer exchange(String method, String path, Map<String, String> headers, Body body, Framing framing,
            boolean answerFirst) {
        Socket socket = null;
        Thread writer = null;
        try {
            socket = new Socket(InetAddress.getLoopbackAddress(), port);
            socket.setSoTimeout(READ_TIMEOUT_MILLIS);
            var out = new BufferedOutputStream(socket.getOutputStream(), BLOCK);
            out.write(head(method, path, headers, body, framing));
            out.flush();
            var in = new BufferedInputStream(socket.getInputStream());
            if (!answerFirst) {
                writer = Thread.ofPlatform().daemon().start(() -> writeQuietly(out, body, framing));
            }
            var answer = read(in);
            if (answerFirst) {
                writer = Thread.ofPlatform().daemon().start(() -> writeQuietly(out, body, framing));
                writer.join(READ_TIMEOUT_MILLIS); // the server reads (swallows) the rest or closes the connection
            }
            socket.close(); // stops a writer the server no longer reads from
            if (writer != null) {
                writer.join(READ_TIMEOUT_MILLIS);
            }
            return answer;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        } finally {
            closeQuietly(socket);
        }
    }

    private static void closeQuietly(Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) { // closing after a failure: nothing left to do
            }
        }
    }

    private byte[] head(String method, String path, Map<String, String> headers, Body body, Framing framing) {
        var head = new StringBuilder(method + " " + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n");
        headers.forEach((name, value) -> head.append(name).append(": ").append(value).append("\r\n"));
        head.append(framing == Framing.CHUNKED ? "Transfer-Encoding: chunked" : "Content-Length: " + body.length());
        return head.append("\r\n\r\n").toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void writeQuietly(OutputStream out, Body body, Framing framing) {
        var block = new byte[BLOCK];
        try {
            for (long offset = 0; offset < body.length(); offset += BLOCK) {
                int count = (int) Math.min(BLOCK, body.length() - offset);
                body.fill(block, offset, count);
                if (framing == Framing.CHUNKED) {
                    out.write((Integer.toHexString(count) + "\r\n").getBytes(StandardCharsets.US_ASCII));
                }
                out.write(block, 0, count);
                if (framing == Framing.CHUNKED) {
                    out.write("\r\n".getBytes(StandardCharsets.US_ASCII));
                }
            }
            if (framing == Framing.CHUNKED) {
                out.write("0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            }
            out.flush();
        } catch (IOException closed) { // the server answered and closed the connection: expected for a large body
        }
    }

    private static Answer read(InputStream in) throws IOException {
        String statusLine;
        try {
            statusLine = line(in);
        } catch (SocketTimeoutException silent) {
            throw new IllegalStateException("no answer within " + READ_TIMEOUT_MILLIS + " ms", silent);
        } catch (IOException closed) {
            return new Answer(-1, Map.of(), new byte[0]);
        }
        int status = Integer.parseInt(statusLine.split(" ", 3)[1]);
        var headers = new LinkedHashMap<String, String>();
        for (var header = line(in); !header.isEmpty(); header = line(in)) {
            int colon = header.indexOf(':');
            headers.put(header.substring(0, colon).trim().toLowerCase(Locale.ROOT), header.substring(colon + 1).trim());
        }
        var body = new ByteArrayOutputStream();
        if ("chunked".equalsIgnoreCase(headers.get("transfer-encoding"))) {
            for (int size = chunkSize(line(in)); size > 0; size = chunkSize(line(in))) {
                body.write(in.readNBytes(size));
                line(in);
            }
            while (!line(in).isEmpty()) { // trailers
            }
        } else if (headers.containsKey("content-length")) {
            body.write(in.readNBytes(Integer.parseInt(headers.get("content-length"))));
        } else {
            body.write(in.readAllBytes());
        }
        return new Answer(status, headers, body.toByteArray());
    }

    private static int chunkSize(String line) {
        int semicolon = line.indexOf(';');
        return Integer.parseInt((semicolon < 0 ? line : line.substring(0, semicolon)).trim(), 16);
    }

    private static String line(InputStream in) throws IOException {
        var bytes = new ByteArrayOutputStream();
        for (int b = in.read(); b != '\n'; b = in.read()) {
            if (b < 0) {
                throw new EOFException("the connection closed");
            }
            bytes.write(b);
        }
        var text = bytes.toString(StandardCharsets.ISO_8859_1);
        return text.endsWith("\r") ? text.substring(0, text.length() - 1) : text;
    }
}
