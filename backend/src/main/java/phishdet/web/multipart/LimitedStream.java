/*
 * Copyright 2007 Pallets
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1.  Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *
 * 2.  Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in the
 *     documentation and/or other materials provided with the distribution.
 *
 * 3.  Neither the name of the copyright holder nor the names of its
 *     contributors may be used to endorse or promote products derived from
 *     this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
 * TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * Ported from Werkzeug 3.1.9 werkzeug/wsgi.py (get_input_stream, LimitedStream); changed: ported to Java.
 */
package phishdet.web.multipart;

import java.io.IOException;
import java.io.InputStream;

import phishdet.web.multipart.TooLarge.Reason;

/**
 * The request body as Flask reads it under gunicorn: Werkzeug's LimitedStream with the maximum content length as its
 * limit (is_max=True). Only that mode is ported: gunicorn sets wsgi.input_terminated (it ends the stream at the
 * Content-Length or at the last chunk, as Tomcat does), so Werkzeug limits the stream to the maximum.
 */
public final class LimitedStream {

    private final InputStream stream;
    private final long limit;
    private long pos;

    private LimitedStream(InputStream stream, long limit) {
        this.stream = stream;
        this.limit = limit;
    }

    /**
     * werkzeug 3.1.9 wsgi.py:143-210, get_input_stream, when the server terminates the input and a maximum is set
     * (werkzeug 3.1.9 wsgi.py:184-200).
     *
     * @param contentLength the Content-Length, or a negative number when there is none: a chunked body, for which
     *        werkzeug 3.1.9 wsgi.py:128-140 and werkzeug 3.1.9 sansio/utils.py:205-227 (get_content_length) give None
     */
    public static LimitedStream getInputStream(InputStream stream, long contentLength, long maxContentLength) {
        // werkzeug 3.1.9 wsgi.py:187-189: a Content-Length over the maximum is refused before anything is read.
        if (contentLength >= 0 && contentLength > maxContentLength) {
            throw new TooLarge(Reason.CONTENT_LENGTH);
        }
        // werkzeug 3.1.9 wsgi.py:193-200: otherwise the body is read through a LimitedStream up to the maximum.
        return new LimitedStream(stream, maxContentLength);
    }

    /**
     * stream.read(size): io.RawIOBase.read calls readinto once (werkzeug 3.1.9 wsgi.py:536-586). gunicorn's input has
     * no readinto, so Werkzeug calls its read(min(size, remaining)), which blocks until it has that many bytes or the
     * body ends; readNBytes does the same. So every read but the last returns exactly {@code size} bytes.
     *
     * @return the bytes read; empty when the body has ended
     * @throws TooLarge (BODY) when called again after the limit was reached
     * @throws ClientDisconnected when reading fails (a broken chunked framing, a body cut short): Werkzeug's 400
     */
    public byte[] read(int size) {
        long remaining = limit - pos; // werkzeug 3.1.9 wsgi.py:538
        if (remaining <= 0) { // werkzeug 3.1.9 wsgi.py:540-542
            onExhausted();
        }
        byte[] data;
        try {
            data = stream.readNBytes((int) Math.min(size, remaining)); // werkzeug 3.1.9 wsgi.py:569-572, 577-578
        } catch (IOException readError) { // werkzeug 3.1.9 wsgi.py:573-575
            onDisconnect(readError); // raises ClientDisconnected
            return new byte[0]; // Werkzeug's "return 0" after it, never reached
        }
        if (data.length == 0) { // werkzeug 3.1.9 wsgi.py:580-583
            onDisconnect(null);
            return data;
        }
        pos += data.length; // werkzeug 3.1.9 wsgi.py:585
        return data;
    }

    /** werkzeug 3.1.9 wsgi.py:484-497: with is_max, reading after the limit is a 413. */
    private void onExhausted() {
        throw new TooLarge(Reason.BODY);
    }

    /**
     * werkzeug 3.1.9 wsgi.py:499-519, with is_max: a read error raises ClientDisconnected, a 400. Zero bytes without
     * an error is not an error: the streamed body has ended, which can't be told apart from a client that stopped
     * sending.
     *
     * @param error the read error, or null when the read gave zero bytes
     */
    private static void onDisconnect(IOException error) {
        if (error != null) {
            throw new ClientDisconnected(error);
        }
    }
}
