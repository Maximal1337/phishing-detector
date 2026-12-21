package phishdet.web.multipart;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import phishdet.web.RequestSizeLimitFilter;
import phishdet.web.multipart.MultipartForm.FileStorage;
import phishdet.web.multipart.MultipartForm.FormField;

/**
 * Whole bodies through LimitedStream, FormDataParser and MultiPartParser, with the API's limits (1,048,576-byte body,
 * 500,000-byte field, 10 parts). Each expectation is what Werkzeug 3.1.9 gives for the same body under gunicorn.
 */
class FormDataParserTest {

    private static final String TYPE = "multipart/form-data; boundary=Bnd7";
    private static final String TEXT = "Content-Disposition: form-data; name=\"text\"";
    private static final String END = "--Bnd7--\r\n";

    private static byte[] latin1(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static String part(String headers, String value) {
        return "--Bnd7\r\n" + headers + "\r\n\r\n" + value + "\r\n";
    }

    /** Parsed as the Flask app parses it, but not silent; with a Content-Length, or chunked. */
    private static MultipartForm parse(String type, byte[] body, boolean chunked) {
        return MultipartWerkzeugCasesTest.parse(type, body, chunked ? -1 : body.length);
    }

    private static MultipartForm parse(String type, String body) {
        return parse(type, latin1(body), false);
    }

    private static byte[] concat(byte[]... pieces) {
        var out = new ByteArrayOutputStream();
        Arrays.stream(pieces).forEach(out::writeBytes);
        return out.toByteArray();
    }

    private static byte[] filled(int count, char c) {
        var bytes = new byte[count];
        Arrays.fill(bytes, (byte) c);
        return bytes;
    }

    private static TooLarge tooLarge(String type, byte[] body, boolean chunked) {
        var thrown = org.assertj.core.api.Assertions.catchThrowable(() -> parse(type, body, chunked));
        assertThat(thrown).isInstanceOf(TooLarge.class);
        return (TooLarge) thrown;
    }

    // --- fields, files, charsets -----------------------------------------------------------------------------------

    @Test
    void fieldsAndFilesComeOutInPartOrder() {
        var form = parse(TYPE, part("Content-Disposition: form-data; name=\"email\"; filename=\"m.eml\"\r\nContent-Type: message/rfc822",
                "From: a\r\n\r\nx") + part(TEXT, "first") + part(TEXT, "second") + END);
        assertThat(form.fields()).containsExactly(new FormField("text", "first"), new FormField("text", "second"));
        assertThat(form.value("text")).contains("first");
        var file = form.file("email").orElseThrow();
        assertThat(file.filename()).isEqualTo("m.eml");
        assertThat(file.contentType()).isEqualTo("message/rfc822");
        assertThat(file.content()).isEqualTo(latin1("From: a\r\n\r\nx"));
    }

    @Test
    void aFilenameParameterMakesAFileEvenWhenEmpty() { // werkzeug 3.1.9 sansio/multipart.py:178-189
        var form = parse(TYPE, part("Content-Disposition: form-data; name=\"email\"; filename=\"\"", "x") + END);
        assertThat(form.fields()).isEmpty();
        assertThat(form.files()).extracting(FileStorage::filename).containsExactly("");
        // No Content-Type header: content_type is None.
        assertThat(form.files()).extracting(FileStorage::contentType).containsOnlyNulls();
    }

    @Test
    void aFieldIsDecodedWithItsCharsetOnlyIfItIsOneOfFour() { // werkzeug 3.1.9 formparser.py:327-340, 403-405
        var value = "café ÿâ\u0082"; // the bytes 63 61 66 e9 20 ff e2 82
        Map<String, String> expected = Map.of(
                "", "caf� ��", // UTF-8, each invalid part replaced
                "; charset=ISO-8859-1", "café ÿâ\u0082",
                "; charset=\"us-ascii\"", "caf� ���",
                "; charset=windows-1252", "caf� ��"); // not on the list: UTF-8
        for (var charset : expected.entrySet()) {
            var form = parse(TYPE, part(TEXT + "\r\nContent-Type: text/plain" + charset.getKey(), value) + END);
            assertThat(form.value("text")).as(charset.getKey()).contains(charset.getValue());
        }
    }

    @Test
    void namesAndFilenamesMayBeQuotedOrRfc2231Encoded() { // werkzeug 3.1.9 http.py:456-631
        var form = parse(TYPE, part("Content-Disposition: form-data; name=\"te\\\"xt\"; filename*=UTF-8''%C3%A9t%C3%A9.eml", "x")
                + part("Content-Disposition: form-data; name=text; filename=\"a%22b\"", "y") + END);
        assertThat(form.files()).extracting(FileStorage::name, FileStorage::filename)
                .containsExactly(org.assertj.core.groups.Tuple.tuple("te\"xt", "été.eml"), org.assertj.core.groups.Tuple.tuple("text", "a\"b"));
    }

    @Test
    void lfOrCrAloneWorkAsLineBreaks() { // werkzeug 3.1.9 sansio/multipart.py:63-67
        for (var lineBreak : List.of("\n", "\r")) {
            var body = (part(TEXT, "hello") + END).replace("\r\n", lineBreak);
            assertThat(parse(TYPE, body).value("text")).as("%s", lineBreak.equals("\n") ? "LF" : "CR").contains("hello");
        }
        assertThat(parse(TYPE, part(TEXT, "a\r\nb\nc\rd") + END).value("text")).contains("a\r\nb\nc\rd");
    }

    @Test
    void aBoundarySplitByA64KiBReadIsStillFound() {
        // werkzeug 3.1.9 formparser.py:307, werkzeug 3.1.9 sansio/multipart.py:271-292
        var head = latin1("--Bnd7\r\n" + TEXT + "\r\n\r\n");
        var tail = latin1("\r\n--Bnd7--\r\n");
        for (int shift = -12; shift <= 12; shift++) {
            for (char filler : new char[] {'z', '\r'}) {
                var value = filled(MultiPartParser.BUFFER_SIZE - head.length + shift, filler);
                var form = parse(TYPE, concat(head, value, tail), false);
                // Werkzeug's quirk, kept: when a read ends right after "\r\n--Bnd7-", the "\r" stays in the value.
                var expected = new String(value, StandardCharsets.ISO_8859_1) + (shift == -9 ? "\r" : "");
                assertThat(form.value("text")).as("shift %d, filler %d", shift, (int) filler).contains(expected);
            }
        }
    }

    // --- invalid forms -----------------------------------------------------------------------------------------------

    @Test
    void invalidFormsCarryWerkzeugsErrorTextAndAreEmptyWhenSilent() { // werkzeug 3.1.9 formparser.py:251-257
        Map<String, String> cases = Map.of(
                part("Content-Type: text/plain", "x") + END, "Missing Content-Disposition header",
                part(TEXT + "; f=\"ÿ\"", "x") + END, "'utf-8' codec can't decode byte 0xff in position 48: invalid start byte",
                part(TEXT, "hello"), "Invalid form-data cannot parse beyond State.DATA",
                "--Bnd7\r\nnot a part", "Invalid form-data cannot parse beyond State.PART",
                "junk", "Invalid form-data cannot parse beyond State.PREAMBLE");
        var silent = new FormDataParser(500_000, 10, true);
        for (var c : cases.entrySet()) {
            assertThatThrownBy(() -> parse(TYPE, c.getKey())).as(c.getValue()).isInstanceOf(InvalidForm.class).hasMessage(c.getValue());
            var stream = LimitedStream.getInputStream(new ByteArrayInputStream(latin1(c.getKey())), -1, RequestSizeLimitFilter.MAX_BODY_BYTES);
            assertThat(silent.parse(stream, "multipart/form-data", Map.of("boundary", "Bnd7"))).isEqualTo(MultipartForm.EMPTY);
        }
    }

    @Test
    void theBoundaryMustBeAsciiAndNotEmpty() { // werkzeug 3.1.9 formparser.py:272-275
        var body = part(TEXT, "x") + END;
        assertThatThrownBy(() -> parse("multipart/form-data", body)).hasMessage("Missing boundary");
        assertThatThrownBy(() -> parse("multipart/form-data; boundary=", body)).hasMessage("Missing boundary");
        assertThatThrownBy(() -> parse("multipart/form-data; boundary=\"Béèx\"", body))
                .isInstanceOf(InvalidForm.class).hasMessage("'ascii' codec can't encode characters in position 1-2: ordinal not in range(128)");
        // Unquoted, the token ends before the first non-ASCII character: the boundary is "B", and the body has none.
        assertThatThrownBy(() -> parse("multipart/form-data; boundary=Béèx", body))
                .hasMessage("Invalid form-data cannot parse beyond State.PREAMBLE");
    }

    @Test
    void onlyMultipartFormDataIsParsed() {
        // werkzeug 3.1.9 formparser.py:241-246, werkzeug 3.1.9 sansio/request.py:335-342
        var body = part(TEXT, "x") + END;
        assertThat(parse("MULTIPART/Form-Data; BOUNDARY=Bnd7", body).value("text")).contains("x"); // case doesn't matter
        assertThat(parse("multipart/form-data; boundary=\"Bnd7\"", body).value("text")).contains("x");
        assertThat(parse("multipart/mixed; boundary=Bnd7", body)).isEqualTo(MultipartForm.EMPTY);
        assertThat(parse(null, body)).isEqualTo(MultipartForm.EMPTY);
        assertThatThrownBy(() -> parse("application/x-www-form-urlencoded", "text=x")).isInstanceOf(UnsupportedOperationException.class);
    }

    // --- limits --------------------------------------------------------------------------------------------------------

    @Test
    void aFieldMayHold500000BytesAndAFileMore() { // werkzeug 3.1.9 formparser.py:392-398
        var head = latin1("--Bnd7\r\n" + TEXT + "\r\n\r\n");
        var tail = latin1("\r\n--Bnd7--\r\n");
        assertThat(parse(TYPE, concat(head, filled(500_000, 'y'), tail), false).value("text")).hasValueSatisfying(v -> assertThat(v).hasSize(500_000));
        for (var chunked : List.of(false, true)) {
            var refused = tooLarge(TYPE, concat(head, filled(500_001, 'y'), tail), chunked);
            assertThat(refused.reason()).isEqualTo(TooLarge.Reason.FIELD);
            assertThat(refused.field()).isEqualTo("text");
        }
        var other = latin1("--Bnd7\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n");
        assertThat(tooLarge(TYPE, concat(other, filled(500_001, 'y'), tail), false).field()).isEqualTo("note");
        var file = latin1("--Bnd7\r\nContent-Disposition: form-data; name=\"email\"; filename=\"m.eml\"\r\n\r\n");
        assertThat(parse(TYPE, concat(file, filled(900_000, 'y'), tail), false).file("email").orElseThrow().content()).hasSize(900_000);
    }

    @Test
    void theBodyLimitRefusesExactly1MiBAsWerkzeugDoes() { // werkzeug 3.1.9 wsgi.py:187-189, 538-542
        var head = latin1("--Bnd7\r\nContent-Disposition: form-data; name=\"email\"; filename=\"big.eml\"\r\n\r\n");
        var tail = latin1("\r\n--Bnd7--\r\n");
        for (var chunked : List.of(false, true)) {
            var under = concat(head, filled(1_048_575 - head.length - tail.length, 'x'), tail);
            assertThat(parse(TYPE, under, chunked).files()).as("1,048,575 chunked=%s", chunked).hasSize(1);
            // 1,048,576 bytes: the form is complete, but the parser reads again after the limit.
            var exact = concat(head, filled(1_048_576 - head.length - tail.length, 'x'), tail);
            assertThat(tooLarge(TYPE, exact, chunked).reason()).isEqualTo(TooLarge.Reason.BODY);
        }
        var over = concat(head, filled(1_048_577 - head.length - tail.length, 'x'), tail);
        assertThat(tooLarge(TYPE, over, false).reason()).isEqualTo(TooLarge.Reason.CONTENT_LENGTH);
        assertThat(tooLarge(TYPE, over, true).reason()).isEqualTo(TooLarge.Reason.BODY);
    }

    @Test
    void theEleventhPartIs413() { // Werkzeug counts parts the same way (werkzeug 3.1.9 sansio/multipart.py:192-195)
        var ten = new StringBuilder();
        for (int i = 0; i < 10; i++) {
            ten.append(part("Content-Disposition: form-data; name=\"p" + i + "\"", "v"));
        }
        assertThat(parse(TYPE, ten + END).fields()).hasSize(10);
        assertThat(tooLarge(TYPE, latin1(ten + part(TEXT, "v") + END), false).reason()).isEqualTo(TooLarge.Reason.PARTS);
    }

    @Test
    void theDecoderBufferHoldsAtMost500000Bytes() { // werkzeug 3.1.9 sansio/multipart.py:130-136
        var longPreamble = concat(filled(600_000, 'a'), latin1("\r\n" + part(TEXT, "x") + END));
        assertThat(tooLarge(TYPE, longPreamble, false).reason()).isEqualTo(TooLarge.Reason.BUFFER);
        var longEpilogue = concat(latin1(part(TEXT, "x") + END), filled(600_000, 'a'));
        assertThat(tooLarge(TYPE, longEpilogue, true).reason()).isEqualTo(TooLarge.Reason.BUFFER);
    }
}
