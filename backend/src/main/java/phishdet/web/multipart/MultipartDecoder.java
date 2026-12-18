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
 * Ported from Werkzeug 3.1.9 werkzeug/sansio/multipart.py and datastructures/headers.py; changed: ported to Java.
 */
package phishdet.web.multipart;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.regex.Pattern;

import phishdet.web.multipart.TooLarge.Reason;

/**
 * Werkzeug's multipart decoder: bytes go in with {@link #receiveData}, events come out of {@link #nextEvent}. It holds
 * only what it hasn't turned into events yet (at most max_form_memory_size bytes); a part's data leaves as it comes.
 *
 * <p>The regexes run on {@link ReceiveBuffer#chars()}, the bytes as characters 0-255, as Python's bytes patterns run
 * on the bytearray.
 */
public final class MultipartDecoder {

    // --- werkzeug 3.1.9 sansio/multipart.py:14-51: the events --------------------------------------------------------

    /** What {@link #nextEvent} returns. */
    public sealed interface Event permits Preamble, Field, File, Data, Epilogue, NeedData {
    }

    /** The bytes before the first boundary (werkzeug 3.1.9 sansio/multipart.py:18-20). */
    public record Preamble(byte[] data) implements Event {
    }

    /** A part without a filename parameter starts (werkzeug 3.1.9 sansio/multipart.py:23-26). */
    public record Field(String name, Headers headers) implements Event {
    }

    /** A part with a filename parameter starts (werkzeug 3.1.9 sansio/multipart.py:29-33). */
    public record File(String name, String filename, Headers headers) implements Event {
    }

    /**
     * Some of the current part's data; moreData is false on its last piece (werkzeug 3.1.9 sansio/multipart.py:36-39).
     */
    public record Data(byte[] data, boolean moreData) implements Event {
    }

    /** The bytes after the closing boundary, when the body has ended (werkzeug 3.1.9 sansio/multipart.py:42-44). */
    public record Epilogue(byte[] data) implements Event {
    }

    /** Nothing more can be decoded until more bytes come (werkzeug 3.1.9 sansio/multipart.py:47-51). */
    public enum NeedData implements Event {
        NEED_DATA
    }

    /**
     * werkzeug 3.1.9 sansio/multipart.py:54-60. Python's str() of a member, as the error text shows it, is "State." and
     * its name.
     */
    enum State {
        PREAMBLE, PART, DATA, DATA_START, EPILOGUE, COMPLETE
    }

    // werkzeug 3.1.9 sansio/multipart.py:63-65: a line break is CRLF by RFC 7578, but many clients send LF or CR alone.
    private static final String LINE_BREAK = "(?:\\r\\n|\\n|\\r)";
    // werkzeug 3.1.9 sansio/multipart.py:66: the blank line that ends a part's headers.
    private static final Pattern BLANK_LINE_RE = Pattern.compile("(?:\\r\\n\\r\\n|\\r\\r|\\n\\n)");
    // werkzeug 3.1.9 sansio/multipart.py:67
    private static final Pattern LINE_BREAK_RE = Pattern.compile(LINE_BREAK);
    // werkzeug 3.1.9 sansio/multipart.py:68-70: a header line continues on the next line when that starts with a space
    // or a tab.
    private static final Pattern HEADER_CONTINUATION_RE = Pattern.compile(LINE_BREAK + "[ \\t]");
    // werkzeug 3.1.9 sansio/multipart.py:71-74: how far back a search starts again, so a boundary split between two
    // reads is still found.
    private static final int SEARCH_EXTRA_LENGTH = 8;
    // werkzeug 3.1.9 sansio/multipart.py:101-102: [^\S\n\r], white space but no line break.
    // On bytes, \s is [ \t\n\r\f\v].
    private static final String HORIZONTAL_SPACE = "[ \\t\\x0B\\f]";

    private final ReceiveBuffer buffer = new ReceiveBuffer();
    private boolean complete;
    private final int maxFormMemorySize;
    private final int maxParts;
    private State state = State.PREAMBLE;
    private final byte[] boundary;
    /** b"--" + boundary, which _parse_data looks for. */
    private final byte[] dashBoundary;
    private final Pattern preambleRe;
    private final Pattern boundaryRe;
    private int searchPosition;
    private int partsDecoded;

    /**
     * werkzeug 3.1.9 sansio/multipart.py:87-125. Werkzeug allows no limits (None); the API always sets both.
     *
     * @param boundary the boundary parameter, ASCII
     */
    public MultipartDecoder(byte[] boundary, int maxFormMemorySize, int maxParts) {
        this.maxFormMemorySize = maxFormMemorySize;
        this.maxParts = maxParts;
        this.boundary = boundary.clone();
        this.dashBoundary = ("--" + new String(boundary, StandardCharsets.ISO_8859_1)).getBytes(StandardCharsets.ISO_8859_1);
        var quoted = Pattern.quote(new String(boundary, StandardCharsets.ISO_8859_1)); // re.escape(boundary)
        // werkzeug 3.1.9 sansio/multipart.py:104-114: the first boundary, with or without a line break before it (many
        // clients and Werkzeug's own tests leave it out). Group 1 starts with "--" when it is the closing boundary (an
        // empty form).
        this.preambleRe = Pattern.compile(LINE_BREAK + "?--" + quoted
                + "(--" + HORIZONTAL_SPACE + "*" + LINE_BREAK + "?|" + HORIZONTAL_SPACE + "*" + LINE_BREAK + ")");
        // werkzeug 3.1.9 sansio/multipart.py:115-123: every later boundary has a line break before and after it, and
        // may have trailing white space; group 1 again tells the closing boundary.
        this.boundaryRe = Pattern.compile(LINE_BREAK + "--" + quoted
                + "(--" + HORIZONTAL_SPACE + "*" + LINE_BREAK + "?|" + HORIZONTAL_SPACE + "*" + LINE_BREAK + ")");
    }

    /**
     * werkzeug 3.1.9 sansio/multipart.py:127-138: add bytes, or null when the body has ended.
     *
     * @throws TooLarge (BUFFER) when the buffer would hold more than max_form_memory_size bytes
     */
    public void receiveData(byte[] data) {
        if (data == null) {
            complete = true;
        } else if (buffer.length() + data.length > maxFormMemorySize) {
            // werkzeug 3.1.9 sansio/multipart.py:134-136: no single event may need more than the limit; MultiPartParser
            // checks fields too.
            throw new TooLarge(Reason.BUFFER);
        } else {
            buffer.append(data);
        }
    }

    /**
     * werkzeug 3.1.9 sansio/multipart.py:140-223: the next event, or {@link NeedData#NEED_DATA}.
     *
     * @throws InvalidForm Werkzeug's ValueError: a part without Content-Disposition, header bytes that aren't UTF-8,
     *         or a body that ended where it can't
     * @throws TooLarge (PARTS) on the part after max_parts
     */
    public Event nextEvent() {
        Event event = NeedData.NEED_DATA;
        switch (state) {
            case PREAMBLE -> event = preamble();
            case PART -> event = part();
            case DATA_START -> {
                // werkzeug 3.1.9 sansio/multipart.py:202-207: the part's first data, an event even when empty.
                var parsed = parseData(true);
                buffer.deleteFirst(parsed.delIndex());
                event = new Data(parsed.data(), parsed.moreData());
                if (parsed.moreData()) {
                    state = State.DATA;
                }
            }
            case DATA -> {
                // werkzeug 3.1.9 sansio/multipart.py:209-213: later data; an empty piece is an event only if last.
                var parsed = parseData(false);
                buffer.deleteFirst(parsed.delIndex());
                if (parsed.data().length > 0 || !parsed.moreData()) {
                    event = new Data(parsed.data(), parsed.moreData());
                }
            }
            case EPILOGUE -> {
                // werkzeug 3.1.9 sansio/multipart.py:215-218: the rest after the closing boundary, once the body ended.
                if (complete) {
                    event = new Epilogue(buffer.copy(0, buffer.length()));
                    buffer.deleteFirst(buffer.length());
                    state = State.COMPLETE;
                }
            }
            case COMPLETE -> {
                // Werkzeug's next_event has no branch for it: NEED_DATA.
            }
        }
        // werkzeug 3.1.9 sansio/multipart.py:220-221: the body has ended, but the decoder needs more.
        if (complete && event == NeedData.NEED_DATA) {
            throw new InvalidForm("Invalid form-data cannot parse beyond State." + state.name());
        }
        return event;
    }

    /** werkzeug 3.1.9 sansio/multipart.py:142-159. */
    private Event preamble() {
        var match = preambleRe.matcher(buffer.chars());
        if (match.find(searchPosition)) {
            state = match.group(1).startsWith("--") ? State.EPILOGUE : State.PART;
            var data = buffer.copy(0, match.start());
            buffer.deleteFirst(match.end());
            searchPosition = 0;
            return new Preamble(data);
        }
        // werkzeug 3.1.9 sansio/multipart.py:154-159: search again from the end, minus room for a boundary that is only
        // partly here.
        searchPosition = Math.max(0, buffer.length() - boundary.length - SEARCH_EXTRA_LENGTH);
        return NeedData.NEED_DATA;
    }

    /** werkzeug 3.1.9 sansio/multipart.py:161-200: a part's headers, up to the blank line. */
    private Event part() {
        var match = BLANK_LINE_RE.matcher(buffer.chars());
        if (!match.find(searchPosition)) {
            // werkzeug 3.1.9 sansio/multipart.py:196-200
            searchPosition = Math.max(0, buffer.length() - SEARCH_EXTRA_LENGTH);
            return NeedData.NEED_DATA;
        }
        var headers = parseHeaders(buffer.copy(0, match.start()));
        // werkzeug 3.1.9 sansio/multipart.py:165-169: the last header ends with one line break; the data starts after
        // the second one.
        int headersEnd = (match.start() + match.end()) / 2;
        buffer.deleteFirst(headersEnd);
        if (!headers.contains("content-disposition")) { // werkzeug 3.1.9 sansio/multipart.py:171-172
            throw new InvalidForm("Missing Content-Disposition header");
        }
        // werkzeug 3.1.9 sansio/multipart.py:174-189: the name and the filename come from the Content-Disposition's
        // parameters; its value ("form-data") is not checked. A filename parameter, even empty, makes the part a file.
        var disposition = OptionsHeader.parse(headers.get("content-disposition"));
        var name = disposition.options().get("name");
        var filename = disposition.options().get("filename");
        Event event = filename != null ? new File(name, filename, headers) : new Field(name, headers);
        state = State.DATA_START;
        searchPosition = 0;
        partsDecoded++;
        if (partsDecoded > maxParts) { // werkzeug 3.1.9 sansio/multipart.py:194-195
            throw new TooLarge(Reason.PARTS);
        }
        return event;
    }

    /**
     * werkzeug 3.1.9 sansio/multipart.py:225-236: one header per line, after joining continued lines.
     *
     * <p>The lines are walked one at a time over the joined bytes, and nothing is built for a line but a check that it
     * is UTF-8: a block of 458,752 bytes of short lines would otherwise keep a String and an array for each of its
     * 229,376 lines (about 18 MB). Only the first Content-Disposition and the first Content-Type are kept, the only
     * headers the decoder and the parser read, so every result and every error is the one Werkzeug gives.
     */
    static Headers parseHeaders(byte[] data) {
        var headers = new Headers();
        // werkzeug 3.1.9 sansio/multipart.py:228: a line break followed by a space or a tab becomes one space.
        var joined = HEADER_CONTINUATION_RE.matcher(new String(data, StandardCharsets.ISO_8859_1)).replaceAll(" ")
                .getBytes(StandardCharsets.ISO_8859_1);
        int start = 0;
        while (start < joined.length) { // werkzeug 3.1.9 sansio/multipart.py:230: bytes.splitlines(), CRLF, LF or CR
            int end = start;
            while (end < joined.length && joined[end] != '\r' && joined[end] != '\n') {
                end++;
            }
            headerLine(headers, joined, start, end);
            start = end + (end + 1 < joined.length && joined[end] == '\r' && joined[end + 1] == '\n' ? 2 : 1);
        }
        return headers;
    }

    /** One line of a part's header block, bytes [from, to): werkzeug 3.1.9 sansio/multipart.py:231-235. */
    private static void headerLine(Headers headers, byte[] bytes, int from, int to) {
        int start = skipSpaceAndTab(bytes, from, to); // line.strip(b" \t")
        int end = trimSpaceAndTab(bytes, start, to);
        if (start == end) {
            return;
        }
        // line.decode(): strict UTF-8; a ValueError ends the whole form. Checked in place; the line is copied only to
        // build the error's text, positions counted from the line's start as Python counts them.
        for (int i = start; i < end; ) {
            int valid = PythonCodecs.utf8SequenceLength(bytes, i);
            if (valid == 0 || i + valid > end) {
                PythonCodecs.decodeUtf8Strict(Arrays.copyOfRange(bytes, start, end)); // throws InvalidForm
                throw new IllegalStateException("a header line that isn't UTF-8 was decoded");
            }
            i += valid;
        }
        // .partition(":"), then name.strip(" \t") and value.strip(" \t"). The first ':' character is the first 0x3A
        // byte: in UTF-8 an ASCII byte is never part of a longer sequence.
        int colon = start;
        while (colon < end && bytes[colon] != ':') {
            colon++;
        }
        int nameStart = start;
        int nameEnd = trimSpaceAndTab(bytes, nameStart, colon);
        int valueStart = colon < end ? skipSpaceAndTab(bytes, colon + 1, end) : end;
        int valueEnd = colon < end ? trimSpaceAndTab(bytes, valueStart, end) : end;
        headers.keep(bytes, nameStart, nameEnd, valueStart, valueEnd);
    }

    /** The first index in [from, to) that isn't a space or a tab, or {@code to}. */
    private static int skipSpaceAndTab(byte[] bytes, int from, int to) {
        while (from < to && (bytes[from] == ' ' || bytes[from] == '\t')) {
            from++;
        }
        return from;
    }

    /** The end of [from, to) without its trailing spaces and tabs. */
    private static int trimSpaceAndTab(byte[] bytes, int from, int to) {
        while (to > from && (bytes[to - 1] == ' ' || bytes[to - 1] == '\t')) {
            to--;
        }
        return to;
    }

    private record ParsedData(byte[] data, int delIndex, boolean moreData) {
    }

    /**
     * werkzeug 3.1.9 sansio/multipart.py:238-269: the data before the next boundary, or what can safely be given out
     * before it.
     */
    private ParsedData parseData(boolean start) {
        var chars = buffer.chars();
        int dataStart = 0;
        if (start) {
            // werkzeug 3.1.9 sansio/multipart.py:241-244: the data starts after a line break (the second half of the
            // blank line).
            var lineBreak = LINE_BREAK_RE.matcher(chars);
            if (!lineBreak.lookingAt()) {
                // Unreachable after part(). Werkzeug would fail here with an AttributeError (a 500), not a ValueError.
                throw new IllegalStateException("a part's data must start with a line break");
            }
            dataStart = lineBreak.end();
        }
        int dataEnd;
        int delIndex;
        boolean found = false;
        if (buffer.indexOf(dashBoundary) == -1) {
            // werkzeug 3.1.9 sansio/multipart.py:248-254: no boundary here; keep back what could be the start of one.
            dataEnd = lastPartialBoundaryIndex(dataStart) + dataStart;
            delIndex = dataEnd;
        } else {
            // werkzeug 3.1.9 sansio/multipart.py:255-268: a boundary, if it has its line breaks; searched from the
            // buffer's start, so the line break before it may be the one after the headers (an empty part).
            var match = boundaryRe.matcher(chars);
            found = match.find();
            if (found) {
                state = match.group(1).startsWith("--") ? State.EPILOGUE : State.PART;
                dataEnd = match.start();
                delIndex = match.end();
            } else {
                dataEnd = lastPartialBoundaryIndex(dataStart) + dataStart;
                delIndex = dataEnd;
            }
        }
        // werkzeug 3.1.9 sansio/multipart.py:269: bytes(data[data_start:data_end]); a Python slice that ends before it
        // starts is empty.
        var data = dataEnd > dataStart ? buffer.copy(dataStart, dataEnd) : new byte[0];
        return new ParsedData(data, delIndex, !found);
    }

    /**
     * werkzeug 3.1.9 sansio/multipart.py:271-292: in the data from {@code from}, the earliest CR or LF after which a
     * boundary could be starting, or the end of the data when there is none within one boundary's length of the end.
     * Returns an index counted from {@code from}.
     */
    private int lastPartialBoundaryIndex(int from) {
        int length = buffer.length() - from;
        int completeBoundaryIndex = length - (2 + dashBoundary.length); // len(b"\r\n--" + boundary)
        int lastNl = buffer.lastIndexOf((byte) '\n', from);
        if (lastNl < 0 || lastNl < completeBoundaryIndex) {
            lastNl = length;
        }
        int lastCr = buffer.lastIndexOf((byte) '\r', from);
        if (lastCr < 0 || lastCr < completeBoundaryIndex) {
            lastCr = length;
        }
        return Math.min(lastNl, lastCr);
    }

    /**
     * A part's headers, looked up as Werkzeug's Headers does (werkzeug 3.1.9 datastructures/headers.py:94-101,
     * 124-165, 333-340): the first header whose name, lower-cased, equals the key lower-cased. Only the two keys the
     * decoder and the parser ever read are kept, each with its first value.
     *
     * <p>A name is compared byte by byte, ASCII letters ignoring case. That is what str.lower() gives for these two
     * keys: the only characters outside ASCII that Python (or Java) lower-cases to ASCII are U+212A KELVIN SIGN, to
     * "k", which neither key holds, and U+0130, to "i" followed by U+0307, two characters.
     */
    public static final class Headers {
        static final String CONTENT_DISPOSITION = "content-disposition";
        static final String CONTENT_TYPE = "content-type";

        private String contentDisposition;
        private String contentType;

        /** A header line's name in bytes [nameStart, nameEnd) and its value, well-formed UTF-8, in [valueStart, valueEnd). */
        void keep(byte[] bytes, int nameStart, int nameEnd, int valueStart, int valueEnd) {
            if (contentDisposition == null && isKey(bytes, nameStart, nameEnd, CONTENT_DISPOSITION)) {
                contentDisposition = new String(bytes, valueStart, valueEnd - valueStart, StandardCharsets.UTF_8);
            } else if (contentType == null && isKey(bytes, nameStart, nameEnd, CONTENT_TYPE)) {
                contentType = new String(bytes, valueStart, valueEnd - valueStart, StandardCharsets.UTF_8);
            }
        }

        private static boolean isKey(byte[] bytes, int start, int end, String key) {
            if (end - start != key.length()) {
                return false;
            }
            for (int i = 0; i < key.length(); i++) {
                int b = bytes[start + i];
                if (b < 0 || Character.toLowerCase((char) b) != key.charAt(i)) {
                    return false;
                }
            }
            return true;
        }

        /** headers.get(key) for Content-Disposition or Content-Type: the first value, or null. */
        public String get(String key) {
            return switch (key.toLowerCase(Locale.ROOT)) {
                case CONTENT_DISPOSITION -> contentDisposition;
                case CONTENT_TYPE -> contentType;
                default -> throw new IllegalArgumentException("only Content-Disposition and Content-Type are kept: " + key);
            };
        }

        /** key in headers, for Content-Disposition or Content-Type. */
        public boolean contains(String key) {
            return get(key) != null;
        }
    }
}
