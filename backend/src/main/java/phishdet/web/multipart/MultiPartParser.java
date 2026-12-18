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
 * Ported from Werkzeug 3.1.9 werkzeug/formparser.py (MultiPartParser, _chunk_iter); changed: ported to Java.
 */
package phishdet.web.multipart;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Locale;

import phishdet.web.multipart.MultipartDecoder.Data;
import phishdet.web.multipart.MultipartDecoder.Epilogue;
import phishdet.web.multipart.MultipartDecoder.Event;
import phishdet.web.multipart.MultipartDecoder.Field;
import phishdet.web.multipart.MultipartDecoder.File;
import phishdet.web.multipart.MultipartDecoder.Headers;
import phishdet.web.multipart.MultipartDecoder.NeedData;
import phishdet.web.multipart.MultipartDecoder.Preamble;
import phishdet.web.multipart.MultipartForm.FileStorage;
import phishdet.web.multipart.MultipartForm.FormField;
import phishdet.web.multipart.TooLarge.Reason;

/**
 * Werkzeug's MultiPartParser: reads the body in 64 KiB pieces, feeds them to the {@link MultipartDecoder} and collects
 * its events into fields and files. Files are kept in memory: the body is at most 1 MiB (Werkzeug spools them to a
 * temporary file after 500 KiB, which changes nothing that the app sees).
 *
 * <p>Memory, per request at its peak: the parts completed so far (a file's bytes; a field's text as a String, up to 2
 * bytes per byte read when every byte becomes a U+FFFD); the current part's ByteArrayOutputStream, whose array grows by
 * doubling (up to twice its data), plus one copy of its bytes when the part completes (toByteArray) and, for a field,
 * the text being decoded; the decoder's buffer (at most 500,000 bytes, in an array of at most 524,288); one 64 KiB
 * read. The body limit bounds all part data at 1 MiB, so this is about 2.3 MiB for a 1 MiB file and about 4 MiB at
 * most (two 500,000-byte fields that aren't UTF-8). A part's headers keep two values only; parsing a header block
 * allocates about twice its size while it runs (917,728 bytes measured for the largest block the buffer lets through,
 * 458,752 bytes of short lines: MultipartDecoderTest).
 */
public final class MultiPartParser {

    /** werkzeug 3.1.9 formparser.py:307: the size of each read. */
    public static final int BUFFER_SIZE = 64 * 1024;

    private final int maxFormMemorySize;
    private final int maxFormParts;

    /** werkzeug 3.1.9 formparser.py:302-322 (without a stream factory: files stay in memory). */
    public MultiPartParser(int maxFormMemorySize, int maxFormParts) {
        this.maxFormMemorySize = maxFormMemorySize;
        this.maxFormParts = maxFormParts;
    }

    /**
     * werkzeug 3.1.9 formparser.py:327-340, get_part_charset: the charset parameter of the part's Content-Type,
     * lower-cased, if it is one of four; otherwise UTF-8.
     */
    static String getPartCharset(Headers headers) {
        var contentType = headers.get("content-type");
        if (contentType != null && !contentType.isEmpty()) {
            var charset = OptionsHeader.parse(contentType).options().getOrDefault("charset", "").toLowerCase(Locale.ROOT);
            // werkzeug 3.1.9 formparser.py:335-338: "A safe list of encodings ... This list will not be extended
            // further."
            if (PythonCodecs.SAFE_CHARSETS.contains(charset)) {
                return charset;
            }
        }
        return "utf-8";
    }

    /**
     * werkzeug 3.1.9 formparser.py:360-424, parse. Werkzeug's content_length argument only sizes the file spooling, so
     * it is left out.
     *
     * @throws InvalidForm Werkzeug's ValueError (the Flask app's silent parser then sees an empty form)
     * @throws TooLarge a 413: the body, the decoder's buffer, a field, or the number of parts went over a limit
     * @throws ClientDisconnected reading the body failed (a 400)
     */
    public MultipartForm parse(LimitedStream stream, byte[] boundary) {
        // werkzeug 3.1.9 formparser.py:368-372
        var parser = new MultipartDecoder(boundary, maxFormMemorySize, maxFormParts);
        var fields = new ArrayList<FormField>();
        var files = new ArrayList<FileStorage>();
        Event currentPart = null;
        Integer fieldSize = null; // the size of the current field so far; null while the part is a file
        ByteArrayOutputStream container = null;

        // werkzeug 3.1.9 formparser.py:377, 427-439 (_chunk_iter): read BUFFER_SIZE bytes at a time until a read
        // returns nothing, then give the decoder null for the end. Werkzeug keeps reading after the closing boundary,
        // so a body that is exactly the limit asks once more and gets the 413 (LimitedStream).
        boolean ended = false;
        while (!ended) {
            byte[] data = stream.read(BUFFER_SIZE);
            ended = data.length == 0;
            parser.receiveData(ended ? null : data); // werkzeug 3.1.9 formparser.py:378
            var event = parser.nextEvent();
            while (!(event instanceof Epilogue) && !(event instanceof NeedData)) { // werkzeug 3.1.9 formparser.py:380
                switch (event) {
                    case Field field -> { // werkzeug 3.1.9 formparser.py:381-385: a field collects its bytes in memory
                        currentPart = field;
                        fieldSize = 0;
                        container = new ByteArrayOutputStream();
                    }
                    case File file -> { // werkzeug 3.1.9 formparser.py:386-390
                        currentPart = file;
                        fieldSize = null;
                        container = new ByteArrayOutputStream();
                    }
                    case Data piece -> {
                        if (fieldSize != null) {
                            // werkzeug 3.1.9 formparser.py:392-398: a field's data adds up to at most
                            // max_form_memory_size bytes.
                            fieldSize += piece.data().length;
                            if (fieldSize > maxFormMemorySize) {
                                throw new TooLarge(Reason.FIELD, ((Field) currentPart).name());
                            }
                        }
                        container.writeBytes(piece.data()); // werkzeug 3.1.9 formparser.py:400
                        if (!piece.moreData()) { // werkzeug 3.1.9 formparser.py:401-420: the part is complete
                            if (currentPart instanceof Field field) {
                                // werkzeug 3.1.9 formparser.py:403-406: decoded with the part's charset; an
                                // ill-formed sequence becomes U+FFFD
                                fields.add(new FormField(field.name(),
                                        PythonCodecs.decode(container.toByteArray(), getPartCharset(field.headers()))));
                            } else if (currentPart instanceof File file) {
                                // werkzeug 3.1.9 formparser.py:408-419: a FileStorage; its content_type is the part's
                                // Content-Type header
                                files.add(new FileStorage(file.name(), file.filename(), container.toByteArray(),
                                        file.headers().get("content-type")));
                            }
                        }
                    }
                    case Preamble ignored -> { // Werkzeug's loop does nothing with it
                    }
                    case Epilogue ignored -> { // not reached: the loop ends on it
                    }
                    case NeedData ignored -> { // not reached: the loop ends on it
                    }
                }
                event = parser.nextEvent(); // werkzeug 3.1.9 formparser.py:422
            }
        }
        return new MultipartForm(fields, files); // werkzeug 3.1.9 formparser.py:424
    }
}
