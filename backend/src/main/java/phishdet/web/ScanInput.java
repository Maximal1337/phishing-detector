package phishdet.web;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Optional;

import phishdet.web.multipart.MultipartForm;
import phishdet.web.multipart.PythonCodecs;

/**
 * The byte rules of a scan's input, as pure functions. They mirror what Flask and Werkzeug do on
 * {@code main}, because the input's bytes are the email's identity: the SHA-256, the cache key and the history row.
 * Multipart bodies are read by phishdet.web.multipart, a port of Werkzeug's parser.
 */
public final class ScanInput {

    /** Werkzeug's max_form_memory_size: a multipart text field may hold at most this many bytes. */
    public static final int MAX_TEXT_FIELD_BYTES = 500_000;

    /** At most this many multipart parts; the 11th is a 413 (difference 5: Werkzeug's default allows 1,000). */
    public static final int MAX_FORM_PARTS = 10;

    private ScanInput() {
    }

    /** True when nothing is left after Python's bytes.strip(): space, \t, \n, \r, \x0b and \x0c only. */
    public static boolean isBlank(byte[] raw) {
        for (byte b : raw) {
            if (b != ' ' && b != '\t' && b != '\n' && b != '\r' && b != 0x0b && b != 0x0c) {
                return false;
            }
        }
        return true;
    }

    /**
     * The bytes the Flask app scans from a multipart form (webapp/__init__.py:168-169): the first "email" file if its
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
     * The first {@code name} value of an urlencoded body or query string, as Werkzeug parses it: the whole text must be
     * UTF-8 (otherwise the form is empty); then urllib's parse_qsl(keep_blank_values=True) with Werkzeug's error
     * handler, which writes percent-decoded bytes that aren't UTF-8 back as %XX (werkzeug 3.1.9 formparser.py:280-298
     * for a body, sansio/request.py:157-177 for the query string).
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
            if (end > start) { // parse_qsl skips an empty pair
                int equals = text.indexOf('=', start, end); // the first '=' of this pair only
                if (keyIs(text, start, equals < 0 ? end : equals, name)) {
                    var value = equals < 0 ? "" : text.substring(equals + 1, end); // keep_blank_values=True
                    return Optional.of(unquote(value.replace('+', ' ')));
                }
            }
            start = end + 1;
        }
        return Optional.empty();
    }

    /**
     * unquote(key.replace("+", " ")) == name for the key text[start, end). A key with no '%' and no '+' is its own
     * unquoted form (urllib's unquote returns a string without '%' unchanged), so it is compared in place.
     */
    private static boolean keyIs(String text, int start, int end, String name) {
        for (int i = start; i < end; i++) {
            char c = text.charAt(i);
            if (c == '%' || c == '+') {
                return unquote(text.substring(start, end).replace('+', ' ')).equals(name);
            }
        }
        return end - start == name.length() && text.regionMatches(start, name, 0, name.length());
    }

    /** urllib.parse.unquote(s, errors="werkzeug.url_quote"): percent-decoding of each run of ASCII characters. */
    static String unquote(String s) {
        return PythonCodecs.urlUnquote(s, ScanInput::decodeQuoted);
    }

    /**
     * UTF-8 decoding where every invalid part (the maximal subpart, as Python's decoder reports it) is written as %XX
     * per byte, upper-case, as urllib's quote(bytes, safe="") does.
     */
    static String decodeQuoted(byte[] bytes) {
        var out = new StringBuilder();
        int i = 0;
        while (i < bytes.length) {
            int valid = PythonCodecs.utf8SequenceLength(bytes, i);
            if (valid > 0) {
                out.append(new String(bytes, i, valid, StandardCharsets.UTF_8));
                i += valid;
            } else {
                int bad = PythonCodecs.utf8MaximalSubpart(bytes, i);
                for (int k = i; k < i + bad; k++) {
                    out.append('%').append(String.format(Locale.ROOT, "%02X", bytes[k] & 0xff));
                }
                i += bad;
            }
        }
        return out.toString();
    }

    private static String strictUtf8(byte[] bytes) throws CharacterCodingException {
        return StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString();
    }
}
