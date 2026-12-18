package phishdet.web.multipart;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;

import org.junit.jupiter.api.Test;

/** get_input_stream and LimitedStream with is_max=True (werkzeug 3.1.9 wsgi.py:184-200, 441-605). */
class LimitedStreamTest {

    /** A stream that hands out at most 3 bytes per read, as a socket may. */
    private static InputStream trickle(byte[] data) {
        return new ByteArrayInputStream(data) {
            @Override
            public synchronized int read(byte[] b, int off, int len) {
                return super.read(b, off, Math.min(len, 3));
            }
        };
    }

    @Test
    void aContentLengthOverTheMaximumIsRefusedBeforeReading() { // werkzeug 3.1.9 wsgi.py:187-189
        assertThatThrownBy(() -> LimitedStream.getInputStream(InputStream.nullInputStream(), 11, 10))
                .isInstanceOf(TooLarge.class).extracting(e -> ((TooLarge) e).reason()).isEqualTo(TooLarge.Reason.CONTENT_LENGTH);
        assertThat(LimitedStream.getInputStream(InputStream.nullInputStream(), 10, 10)).isNotNull();
        assertThat(LimitedStream.getInputStream(InputStream.nullInputStream(), -1, 10)).isNotNull(); // chunked: no check
    }

    @Test
    void everyReadButTheLastIsFullAndTheEndIsEmpty() { // werkzeug 3.1.9 wsgi.py:570-583, gunicorn's Body.read
        var stream = LimitedStream.getInputStream(trickle("abcdefgh".getBytes()), -1, 100);
        assertThat(stream.read(5)).isEqualTo("abcde".getBytes());
        assertThat(stream.read(5)).isEqualTo("fgh".getBytes());
        // the body has ended: no error with is_max (werkzeug 3.1.9 wsgi.py:514-519)
        assertThat(stream.read(5)).isEmpty();
        assertThat(stream.read(5)).isEmpty();
    }

    @Test
    void readingAgainAfterTheLimitIs413() { // werkzeug 3.1.9 wsgi.py:538-542, 484-497
        var exact = LimitedStream.getInputStream(new ByteArrayInputStream(new byte[10]), -1, 10);
        assertThat(exact.read(6)).hasSize(6);
        assertThat(exact.read(6)).hasSize(4); // only up to the limit
        assertThatThrownBy(() -> exact.read(6)).isInstanceOf(TooLarge.class).extracting(e -> ((TooLarge) e).reason()).isEqualTo(TooLarge.Reason.BODY);
        // One byte under the limit: the next read finds the end, not the limit.
        var under = LimitedStream.getInputStream(new ByteArrayInputStream(new byte[9]), -1, 10);
        assertThat(under.read(6)).hasSize(6);
        assertThat(under.read(6)).hasSize(3);
        assertThat(under.read(6)).isEmpty();
        // A longer chunked body is cut at the limit, then refused.
        var longer = LimitedStream.getInputStream(new ByteArrayInputStream(new byte[25]), -1, 10);
        assertThat(longer.read(64)).hasSize(10);
        assertThatThrownBy(() -> longer.read(64)).isInstanceOf(TooLarge.class);
    }

    /** The server's stream fails after {@code good} bytes, as Tomcat's does on a broken chunked framing. */
    private static InputStream failingAfter(int good) {
        return new InputStream() {
            private int given;

            @Override
            public int read() throws IOException {
                if (given == good) {
                    throw new IOException("invalid chunk size");
                }
                given++;
                return 'a';
            }
        };
    }

    @Test
    void aReadErrorIsClientDisconnectedA400() { // werkzeug 3.1.9 wsgi.py:569-575, 499-515
        for (int good : new int[] {0, 3}) {
            var stream = LimitedStream.getInputStream(failingAfter(good), -1, 100);
            assertThatThrownBy(() -> stream.read(10)).isInstanceOf(ClientDisconnected.class).hasCauseInstanceOf(IOException.class);
        }
        var stream = LimitedStream.getInputStream(failingAfter(4), -1, 100);
        assertThat(stream.read(4)).hasSize(4); // the bytes before the error are read as usual
        assertThatThrownBy(() -> stream.read(4)).isInstanceOf(ClientDisconnected.class);
    }
}
