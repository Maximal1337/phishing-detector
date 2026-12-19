package phishdet.web.multipart;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import phishdet.web.multipart.MultipartDecoder.Data;
import phishdet.web.multipart.MultipartDecoder.Epilogue;
import phishdet.web.multipart.MultipartDecoder.Field;
import phishdet.web.multipart.MultipartDecoder.File;
import phishdet.web.multipart.MultipartDecoder.NeedData;
import phishdet.web.multipart.MultipartDecoder.Preamble;

/**
 * The decoder's events, one rule of werkzeug 3.1.9 sansio/multipart.py at a time. Each expected list is what
 * Werkzeug's own MultipartDecoder gives for the same pieces ("NEED" is NEED_DATA; the end of the body comes last).
 */
class MultipartDecoderTest {

    private static final String CD = "Content-Disposition: form-data; name=\"text\"";

    private static byte[] bytes(String latin1) {
        return latin1.getBytes(StandardCharsets.ISO_8859_1);
    }

    /** Feeds the pieces, then the end, and lists the events (or the error that ended them). */
    private static List<String> events(int maxFormMemorySize, int maxParts, String... pieces) {
        var decoder = new MultipartDecoder(bytes("B"), maxFormMemorySize, maxParts);
        var out = new ArrayList<String>();
        var feeds = new ArrayList<byte[]>();
        for (var piece : pieces) {
            feeds.add(bytes(piece));
        }
        feeds.add(null);
        try {
            for (var feed : feeds) {
                decoder.receiveData(feed);
                for (var done = false; !done; ) {
                    var event = decoder.nextEvent();
                    done = event instanceof NeedData || event instanceof Epilogue;
                    out.add(switch (event) {
                        case Preamble p -> "Preamble(" + text(p.data()) + ")";
                        case Field f -> "Field(" + f.name() + ")";
                        case File f -> "File(" + f.name() + "," + f.filename() + ")";
                        case Data d -> "Data(" + text(d.data()) + "," + d.moreData() + ")";
                        case Epilogue e -> "Epilogue(" + text(e.data()) + ")";
                        case NeedData n -> "NEED";
                    });
                }
            }
        } catch (InvalidForm error) {
            out.add("ValueError: " + error.getMessage());
        } catch (TooLarge error) {
            out.add("TooLarge: " + error.reason());
        }
        return out;
    }

    private static List<String> events(String... pieces) {
        return events(500_000, 10, pieces);
    }

    private static String text(byte[] data) {
        return new String(data, StandardCharsets.ISO_8859_1);
    }

    @Test
    void crlfLfOrCrAloneEndLines() { // werkzeug 3.1.9 sansio/multipart.py:63-67
        var expected = List.of("Preamble()", "Field(text)", "Data(hello,false)", "NEED", "Epilogue()");
        assertThat(events("--B\r\n" + CD + "\r\n\r\nhello\r\n--B--\r\n")).isEqualTo(expected);
        assertThat(events("--B\n" + CD + "\n\nhello\n--B--\n")).isEqualTo(expected);
        assertThat(events("--B\r" + CD + "\r\rhello\r--B--\r")).isEqualTo(expected);
    }

    @Test
    void preambleEpilogueAndWhiteSpaceAfterABoundary() { // werkzeug 3.1.9 sansio/multipart.py:104-123, 142-159, 215-218
        assertThat(events("pre\r\n--B \t\r\n" + CD + "\r\n\r\nhello\r\n--B-- \r\nepi"))
                .containsExactly("Preamble(pre)", "Field(text)", "Data(hello,false)", "NEED", "Epilogue(epi)");
        // The closing boundary first: an empty form.
        assertThat(events("--B--")).containsExactly("Preamble()", "NEED", "Epilogue()");
    }

    @Test
    void continuedHeaderLinesAreJoined() { // werkzeug 3.1.9 sansio/multipart.py:68-70, 228
        assertThat(events("--B\r\nContent-Disposition: form-data;\r\n\tname=\"text\";\n filename=\"a.eml\"\r\n\r\nx\r\n--B--"))
                .containsExactly("Preamble()", "File(text,a.eml)", "Data(x,false)", "NEED", "Epilogue()");
    }

    @Test
    void aPartWithoutContentDispositionEndsTheForm() { // werkzeug 3.1.9 sansio/multipart.py:171-172
        assertThat(events("--B\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--"))
                .containsExactly("Preamble()", "ValueError: Missing Content-Disposition header");
        // A Content-Disposition without a name parameter is a field named None.
        assertThat(events("--B\r\nContent-Disposition: form-data\r\n\r\nx\r\n--B--"))
                .containsExactly("Preamble()", "Field(null)", "Data(x,false)", "NEED", "Epilogue()");
    }

    @Test
    void headerBytesThatAreNotUtf8EndTheForm() { // werkzeug 3.1.9 sansio/multipart.py:234
        assertThat(events("--B\r\n" + CD + "; f=\"ÿ\"\r\n\r\nx\r\n--B--")).containsExactly("Preamble()",
                "ValueError: 'utf-8' codec can't decode byte 0xff in position 48: invalid start byte");
    }

    @Test
    void aBodyThatEndsTooEarlyIsInvalid() { // werkzeug 3.1.9 sansio/multipart.py:220-221
        assertThat(events("junk")).containsExactly("NEED", "ValueError: Invalid form-data cannot parse beyond State.PREAMBLE");
        assertThat(events("--B\r\nX: y")).containsExactly("Preamble()", "NEED",
                "ValueError: Invalid form-data cannot parse beyond State.PART");
        assertThat(events("--B\r\n" + CD + "\r\n\r\nab")).containsExactly("Preamble()", "Field(text)", "Data(ab,true)", "NEED",
                "ValueError: Invalid form-data cannot parse beyond State.DATA");
    }

    @Test
    void aBoundarySplitBetweenTwoReadsIsHeldBack() { // werkzeug 3.1.9 sansio/multipart.py:248-254, 271-292
        assertThat(events("--B\r\n" + CD + "\r\n\r\ndata\r\n--", "B--\r\n"))
                .containsExactly("Preamble()", "Field(text)", "Data(data,true)", "NEED", "Data(,false)", "NEED", "Epilogue()");
        assertThat(events("--B\r\n" + CD + "\r\n\r\ndata\r", "\n--B--\r\n"))
                .containsExactly("Preamble()", "Field(text)", "Data(data,true)", "NEED", "Data(,false)", "NEED", "Epilogue()");
        // An empty piece in the middle of a part is no event (werkzeug 3.1.9 sansio/multipart.py:212).
        assertThat(events("--B\r\n" + CD + "\r\n\r\nab", "", "cd\r\n--B--"))
                .containsExactly("Preamble()", "Field(text)", "Data(ab,true)", "NEED", "NEED", "Data(cd,false)", "NEED", "Epilogue()");
    }

    @Test
    void anEmptyPartUsesTheBlankLinesSecondHalfAsTheBoundarysLineBreak() { // werkzeug 3.1.9 sansio/multipart.py:241-269
        assertThat(events("--B\r\n" + CD + "\r\n\r\n--B--\r\n"))
                .containsExactly("Preamble()", "Field(text)", "Data(,false)", "NEED", "Epilogue()");
    }

    @Test
    void thePartAfterMaxPartsIs413() { // werkzeug 3.1.9 sansio/multipart.py:192-195
        var part = "--B\r\n" + CD + "\r\n\r\n";
        assertThat(events(500_000, 2, part + "x\r\n" + part + "y\r\n" + part + "z\r\n--B--"))
                .containsExactly("Preamble()", "Field(text)", "Data(x,false)", "Field(text)", "Data(y,false)", "TooLarge: PARTS");
    }

    @Test
    void theBufferHoldsAtMostMaxFormMemorySize() { // werkzeug 3.1.9 sansio/multipart.py:130-136
        assertThat(events(10, 10, "123456", "7890"))
                .containsExactly("NEED", "NEED", "ValueError: Invalid form-data cannot parse beyond State.PREAMBLE");
        assertThat(events(10, 10, "123456", "78901")).containsExactly("NEED", "TooLarge: BUFFER");
    }

    @Test
    void headersAreLookedUpCaseInsensitivelyFirstMatchFirst() { // werkzeug 3.1.9 datastructures/headers.py:94-101
        var headers = MultipartDecoder.parseHeaders(bytes("content-TYPE: a\r\nContent-Type: b\r\nX \t:  y \t\r\nnocolon"));
        assertThat(headers.get("Content-Type")).isEqualTo("a");
        assertThat(headers.contains("content-disposition")).isFalse();
        // a line without ":" is a header with an empty value; spaces and tabs around the name and the value go
        assertThat(MultipartDecoder.parseHeaders(bytes("Content-Disposition")).get("content-disposition")).isEmpty();
        assertThat(MultipartDecoder.parseHeaders(bytes(" \tContent-Type \t: \t a: b \t\n")).get("content-type")).isEqualTo("a: b");
        // only these two names are kept; a name that differs by more than ASCII case is another header
        assertThat(MultipartDecoder.parseHeaders(bytes("Content-Ty\u00c3\u00a9: x\nContent-Type: y")).get("content-type")).isEqualTo("y");
        assertThatThrownBy(() -> headers.get("x")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void aHeaderLineThatIsNotUtf8EndsTheFormWithPythonsText() { // werkzeug 3.1.9 sansio/multipart.py:234
        assertThatThrownBy(() -> MultipartDecoder.parseHeaders(bytes("Content-Type: a\nX-A: \u00ff\n")))
                .isInstanceOf(InvalidForm.class)
                .hasMessage("'utf-8' codec can't decode byte 0xff in position 5: invalid start byte");
        assertThatThrownBy(() -> MultipartDecoder.parseHeaders(bytes("X: \u00e2\u0082")))
                .isInstanceOf(InvalidForm.class)
                .hasMessage("'utf-8' codec can't decode bytes in position 3-4: unexpected end of data");
    }

    @Test
    void aHeaderBlockOfShortLinesAllocatesAboutItsOwnSize() {
        // The largest block the buffer lets through (7 reads of 64 KiB) as 229,376 lines "a\n": the lines are walked in
        // place, so what is allocated (and so at most kept) stays a few copies of the block, not ~40 bytes a line.
        var block = "a\n".repeat(229_376).getBytes(StandardCharsets.ISO_8859_1);
        var threads = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        MultipartDecoder.parseHeaders(block); // warm up
        long before = threads.getCurrentThreadAllocatedBytes();
        var headers = MultipartDecoder.parseHeaders(block);
        long allocated = threads.getCurrentThreadAllocatedBytes() - before;
        assertThat(headers.contains("content-type")).isFalse();
        System.out.printf("a 458,752-byte header block of short lines allocated %,d bytes%n", allocated);
        assertThat(allocated).isLessThan(10L * block.length); // the line-by-line lists took about 34 MB
    }
}
