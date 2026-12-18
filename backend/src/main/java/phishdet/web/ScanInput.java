package phishdet.web;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The byte rules of a scan's input, as pure functions. They mirror what Flask and Werkzeug do on
 * {@code main}, because the input's bytes are the email's identity: the SHA-256, the cache key and the history row.
 */
public final class ScanInput {

    /** Werkzeug's max_form_memory_size: a multipart text field may hold at most this many bytes. */
    public static final int MAX_TEXT_FIELD_BYTES = 500_000;

    private static final Map<String, Charset> PART_CHARSETS = Map.of(
            "ascii", StandardCharsets.US_ASCII, "us-ascii", StandardCharsets.US_ASCII,
            "utf-8", StandardCharsets.UTF_8, "iso-8859-1", StandardCharsets.ISO_8859_1);
    private static final Pattern CHARSET = Pattern.compile(";\\s*charset\\s*=\\s*\"?([^\";\\s]*)\"?", Pattern.CASE_INSENSITIVE);
    private static final Pattern ASCII_RUNS = Pattern.compile("[\\x00-\\x7f]+");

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

    /** The media type without parameters, lower-cased ("" when there is none). */
    public static String mimetype(String contentType) {
        if (contentType == null) {
            return "";
        }
        int semicolon = contentType.indexOf(';');
        return (semicolon < 0 ? contentType : contentType.substring(0, semicolon)).trim().toLowerCase(Locale.ROOT);
    }

    /**
     * A multipart text field as Werkzeug turns it into str (decoded with the part's charset if it is one of four,
     * otherwise UTF-8, invalid bytes replaced), then encoded to UTF-8 again by the web app.
     */
    public static byte[] textField(byte[] bytes, String partContentType) {
        var charset = StandardCharsets.UTF_8;
        if (partContentType != null) {
            Matcher m = CHARSET.matcher(partContentType);
            if (m.find()) {
                charset = PART_CHARSETS.getOrDefault(m.group(1).toLowerCase(Locale.ROOT), StandardCharsets.UTF_8);
            }
        }
        var text = charset.equals(StandardCharsets.UTF_8) ? decodeReplacing(bytes) : new String(bytes, charset);
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /** bytes.decode("utf-8", "replace"): one U+FFFD per maximal subpart of an ill-formed sequence, as Python does. */
    static String decodeReplacing(byte[] bytes) {
        var out = new StringBuilder();
        int i = 0;
        while (i < bytes.length) {
            int valid = Utf8.validSequenceLength(bytes, i);
            if (valid > 0) {
                out.append(new String(bytes, i, valid, StandardCharsets.UTF_8));
                i += valid;
            } else {
                out.append('\uFFFD');
                i += Utf8.maximalSubpartLength(bytes, i);
            }
        }
        return out.toString();
    }

    /**
     * The first {@code name} value of an urlencoded body, as Werkzeug parses it: the whole body must be UTF-8 (otherwise
     * the form is empty); then urllib's parse_qsl(keep_blank_values=True) with Werkzeug's error handler, which writes
     * percent-decoded bytes that aren't UTF-8 back as %XX.
     */
    public static Optional<String> urlencodedField(byte[] body, String name) {
        String text;
        try {
            text = strictUtf8(body);
        } catch (CharacterCodingException notUtf8) {
            return Optional.empty();
        }
        for (var pair : text.split("&", -1)) {
            if (pair.isEmpty()) {
                continue;
            }
            int equals = pair.indexOf('=');
            var key = equals < 0 ? pair : pair.substring(0, equals);
            var value = equals < 0 ? "" : pair.substring(equals + 1);
            if (unquote(key.replace('+', ' ')).equals(name)) {
                return Optional.of(unquote(value.replace('+', ' ')));
            }
        }
        return Optional.empty();
    }

    /** urllib.parse.unquote(s, errors="werkzeug.url_quote"): percent-decoding of each run of ASCII characters. */
    static String unquote(String s) {
        if (s.indexOf('%') < 0) {
            return s;
        }
        var out = new StringBuilder();
        var runs = ASCII_RUNS.matcher(s);
        int last = 0;
        while (runs.find()) {
            out.append(s, last, runs.start()); // non-ASCII characters are kept as they are
            out.append(decodeQuoted(percentDecode(runs.group())));
            last = runs.end();
        }
        return out.append(s.substring(last)).toString();
    }

    /** urllib.parse.unquote_to_bytes: %XX with two hex digits becomes a byte; anything else stays as it is. */
    static byte[] percentDecode(String ascii) {
        var out = new ByteArrayOutputStream();
        for (int i = 0; i < ascii.length(); i++) {
            char c = ascii.charAt(i);
            if (c == '%' && i + 2 < ascii.length() && hex(ascii.charAt(i + 1)) >= 0 && hex(ascii.charAt(i + 2)) >= 0) {
                out.write(hex(ascii.charAt(i + 1)) * 16 + hex(ascii.charAt(i + 2)));
                i += 2;
            } else {
                out.write(c);
            }
        }
        return out.toByteArray();
    }

    /**
     * UTF-8 decoding where every invalid part (the maximal subpart, as Python's decoder reports it) is written as %XX
     * per byte, upper-case, as urllib's quote(bytes, safe="") does.
     */
    static String decodeQuoted(byte[] bytes) {
        var out = new StringBuilder();
        int i = 0;
        while (i < bytes.length) {
            int valid = Utf8.validSequenceLength(bytes, i);
            if (valid > 0) {
                out.append(new String(bytes, i, valid, StandardCharsets.UTF_8));
                i += valid;
            } else {
                int bad = Utf8.maximalSubpartLength(bytes, i);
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

    private static int hex(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }

    /** Well-formed UTF-8 by the Unicode Standard, table 3-7, and the "maximal subpart" of an ill-formed sequence. */
    static final class Utf8 {
        private Utf8() {
        }

        /** The length of the well-formed sequence starting at i, or 0 when it isn't one. */
        static int validSequenceLength(byte[] b, int i) {
            int n = expectedLength(b[i] & 0xff);
            if (n == 0 || i + n > b.length) {
                return n == 1 ? 1 : 0;
            }
            for (int k = 1; k < n; k++) {
                if (!continuationOk(b[i] & 0xff, k, b[i + k] & 0xff)) {
                    return 0;
                }
            }
            return n;
        }

        /** How many bytes from i form the maximal subpart of an ill-formed sequence (at least 1). */
        static int maximalSubpartLength(byte[] b, int i) {
            int n = expectedLength(b[i] & 0xff);
            if (n <= 1) {
                return 1;
            }
            int k = 1;
            while (k < n && i + k < b.length && continuationOk(b[i] & 0xff, k, b[i + k] & 0xff)) {
                k++;
            }
            return k;
        }

        private static int expectedLength(int lead) {
            if (lead <= 0x7f) {
                return 1;
            }
            if (lead >= 0xc2 && lead <= 0xdf) {
                return 2;
            }
            if (lead >= 0xe0 && lead <= 0xef) {
                return 3;
            }
            if (lead >= 0xf0 && lead <= 0xf4) {
                return 4;
            }
            return 0; // 0x80-0xc1 and 0xf5-0xff never start a sequence
        }

        private static boolean continuationOk(int lead, int position, int b) {
            if (position == 1) {
                int low = 0x80;
                int high = 0xbf;
                switch (lead) {
                    case 0xe0 -> low = 0xa0;
                    case 0xed -> high = 0x9f;
                    case 0xf0 -> low = 0x90;
                    case 0xf4 -> high = 0x8f;
                    default -> { }
                }
                return b >= low && b <= high;
            }
            return b >= 0x80 && b <= 0xbf;
        }
    }
}
