package phishdet.web;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.Optional;

import phishdet.web.multipart.MultipartForm;

/**
 * The byte rules of a scan's input, as pure functions. The scanned bytes are the email's identity: its SHA-256, its cache
 * key and its history row.
 */
public final class ScanInput {

    /** A multipart text field may hold at most this many bytes. */
    public static final int MAX_TEXT_FIELD_BYTES = 500_000;

    /** At most this many multipart parts; the 11th is a 413. */
    public static final int MAX_FORM_PARTS = 10;

    private ScanInput() {
    }

    /** True when there is nothing but ASCII whitespace: space, \t, \n, \r, \x0b and \x0c, as the detector strips it. */
    public static boolean isBlank(byte[] raw) {
        for (byte b : raw) {
            if (b != ' ' && b != '\t' && b != '\n' && b != '\r' && b != 0x0b && b != 0x0c) {
                return false;
            }
        }
        return true;
    }

    /**
     * The bytes scanned from a multipart form: the first "email" file if its
     * file name isn't empty (a FileStorage with an empty name is false in Python,
     * werkzeug 3.1.9 datastructures/file_storage.py:145-146), otherwise the first "text" field encoded as UTF-8,
     * otherwise nothing.
     */
    public static byte[] multipartInput(MultipartForm form) {
        var upload = form.file("email");
        if (upload.isPresent() && !upload.get().filename().isEmpty()) {
            return upload.get().content();
        }
        return form.value("text").orElse("").getBytes(StandardCharsets.UTF_8);
    }

    /**
     * The first {@code name} value of an urlencoded body or query string, "" for a name without a value. The whole text
     * must be UTF-8, otherwise the form is empty.
     *
     * <p>The pairs are walked one at a time and only the current key is built, so a body of many short pairs (a 1 MiB
     * body of {@code a&} has 524,288) costs no more memory than its decoded text: splitting it first would build every
     * pair at once, about 30 times the body.
     */
    public static Optional<String> urlencodedField(byte[] body, String name) {
        String text;
        try {
            text = strictUtf8(body);
        } catch (CharacterCodingException notUtf8) {
            return Optional.empty();
        }
        int start = 0;
        while (start <= text.length()) {
            int end = text.indexOf('&', start);
            if (end < 0) {
                end = text.length();
            }
            if (end > start) { // an empty pair ("&&") is skipped
                int equals = text.indexOf('=', start, end); // the first '=' of this pair only
                if (keyIs(text, start, equals < 0 ? end : equals, name)) {
                    return Optional.of(equals < 0 ? "" : decode(text.substring(equals + 1, end)));
                }
            }
            start = end + 1;
        }
        return Optional.empty();
    }

    /**
     * True when the key text[start, end) is {@code name} once it is decoded. A key with no '%' and no '+' is compared in
     * place, so many short pairs build no strings.
     */
    private static boolean keyIs(String text, int start, int end, String name) {
        for (int i = start; i < end; i++) {
            char c = text.charAt(i);
            if (c == '%' || c == '+') {
                return decode(text.substring(start, end)).equals(name);
            }
        }
        return end - start == name.length() && text.regionMatches(start, name, 0, name.length());
    }

    /**
     * A name or a value decoded: "+" is a space and %XX a byte, a "%" without two hex digits stays as it is (URLDecoder
     * would throw), and bytes that aren't UTF-8 become U+FFFD, as in a multipart text.
     */
    private static String decode(String encoded) {
        var in = encoded.getBytes(StandardCharsets.UTF_8);
        var out = new ByteArrayOutputStream(in.length);
        for (int i = 0; i < in.length; i++) {
            if (in[i] == '%' && i + 2 < in.length && HexFormat.isHexDigit(in[i + 1]) && HexFormat.isHexDigit(in[i + 2])) {
                out.write(HexFormat.fromHexDigit(in[i + 1]) * 16 + HexFormat.fromHexDigit(in[i + 2]));
                i += 2;
            } else {
                out.write(in[i] == '+' ? ' ' : in[i]);
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static String strictUtf8(byte[] bytes) throws CharacterCodingException {
        return StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString();
    }
}
