package phishdet.web.multipart;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * The parts of Python 3's codecs that Werkzeug's form parsing calls, with Python's results and Python's error texts.
 * Written anew from CPython 3.13's documented behaviour (no CPython code is copied): bytes.decode("utf-8") with
 * "strict" and "replace", str.encode("ascii"), urllib.parse.unquote and unquote_to_bytes. UTF-8 follows the Unicode
 * Standard (table 3-7) and its "maximal subpart" rule, as CPython's decoder does: an ill-formed sequence is replaced,
 * or reported, as one unit.
 */
public final class PythonCodecs {

    /** The only charsets Werkzeug decodes a part or an RFC 2231 value with; any other is ignored. */
    public static final Set<String> SAFE_CHARSETS = Set.of("ascii", "us-ascii", "utf-8", "iso-8859-1");

    private static final Pattern ASCII_RUNS = Pattern.compile("[\\x00-\\x7f]+");

    private PythonCodecs() {
    }

    /** bytes.decode(encoding, "replace") for one of {@link #SAFE_CHARSETS}. */
    public static String decode(byte[] bytes, String encoding) {
        return switch (encoding) {
            // Python's ASCII decoder replaces each byte over 0x7f with one U+FFFD, as Java's does.
            case "ascii", "us-ascii" -> new String(bytes, StandardCharsets.US_ASCII);
            case "iso-8859-1" -> new String(bytes, StandardCharsets.ISO_8859_1);
            case "utf-8" -> decodeUtf8Replacing(bytes);
            default -> throw new IllegalArgumentException("not a charset Werkzeug decodes with");
        };
    }

    /**
     * bytes.decode("utf-8", "replace"): one U+FFFD per maximal subpart of an ill-formed sequence. Well-formed bytes,
     * the usual case, are checked first and then decoded by the JDK in one step, which gives the same text.
     */
    public static String decodeUtf8Replacing(byte[] bytes) {
        return isWellFormedUtf8(bytes) ? new String(bytes, StandardCharsets.UTF_8) : decodeUtf8BySequence(bytes);
    }

    /** True when the bytes are well-formed UTF-8 throughout (Unicode table 3-7). */
    static boolean isWellFormedUtf8(byte[] bytes) {
        int i = 0;
        while (i < bytes.length) {
            int valid = utf8SequenceLength(bytes, i);
            if (valid == 0) {
                return false;
            }
            i += valid;
        }
        return true;
    }

    /**
     * decodeUtf8Replacing for bytes that aren't well-formed: each run of well-formed sequences is decoded as it is,
     * each ill-formed sequence (its maximal subpart) becomes one U+FFFD.
     */
    static String decodeUtf8BySequence(byte[] bytes) {
        var out = new StringBuilder(bytes.length);
        int i = 0;
        while (i < bytes.length) {
            int start = i;
            int valid = utf8SequenceLength(bytes, i);
            while (valid > 0) {
                i += valid;
                valid = i < bytes.length ? utf8SequenceLength(bytes, i) : 0;
            }
            if (i > start) {
                out.append(new String(bytes, start, i - start, StandardCharsets.UTF_8));
            }
            if (i < bytes.length) {
                out.append('\uFFFD');
                i += utf8MaximalSubpart(bytes, i);
            }
        }
        return out.toString();
    }

    /**
     * bytes.decode("utf-8"), strict. The first ill-formed sequence raises Python's UnicodeDecodeError, a ValueError;
     * here an {@link InvalidForm} with the same text, e.g. {@code 'utf-8' codec can't decode byte 0xff in position 3:
     * invalid start byte}.
     */
    public static String decodeUtf8Strict(byte[] bytes) {
        int i = 0;
        while (i < bytes.length) {
            int valid = utf8SequenceLength(bytes, i);
            if (valid > 0) {
                i += valid;
                continue;
            }
            int bad = utf8MaximalSubpart(bytes, i);
            String reason;
            if (utf8ExpectedLength(bytes[i] & 0xff) == 0) {
                reason = "invalid start byte"; // 0x80-0xc1 or 0xf5-0xff
            } else if (i + bad == bytes.length) {
                reason = "unexpected end of data"; // a valid start of a sequence, cut off by the end
            } else {
                reason = "invalid continuation byte";
            }
            throw new InvalidForm(bad == 1
                    ? String.format(Locale.ROOT, "'utf-8' codec can't decode byte 0x%02x in position %d: %s", bytes[i] & 0xff, i, reason)
                    : String.format(Locale.ROOT, "'utf-8' codec can't decode bytes in position %d-%d: %s", i, i + bad - 1, reason));
        }
        return new String(bytes, StandardCharsets.UTF_8);
    }

    /**
     * str.encode("ascii"), strict. The first run of non-ASCII characters raises Python's UnicodeEncodeError, a
     * ValueError; here an {@link InvalidForm} with the same text. Positions count code points, as Python's do.
     */
    public static byte[] encodeAscii(String text) {
        int position = 0;
        int i = 0;
        while (i < text.length()) {
            int c = text.codePointAt(i);
            if (c >= 0x80) {
                int end = position + 1;
                int j = i + Character.charCount(c);
                while (j < text.length() && text.codePointAt(j) >= 0x80) {
                    end++;
                    j += Character.charCount(text.codePointAt(j));
                }
                throw new InvalidForm(end == position + 1
                        ? "'ascii' codec can't encode character '" + escape(c) + "' in position " + position
                                + ": ordinal not in range(128)"
                        : "'ascii' codec can't encode characters in position " + position + "-" + (end - 1)
                                + ": ordinal not in range(128)");
            }
            position++;
            i += Character.charCount(c);
        }
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    /** How Python's error text writes a character: \xNN, backslash-uNNNN or \UNNNNNNNN, lower-case hex. */
    private static String escape(int c) {
        if (c <= 0xff) {
            return String.format(Locale.ROOT, "\\x%02x", c);
        }
        return c <= 0xffff ? String.format(Locale.ROOT, "\\u%04x", c) : String.format(Locale.ROOT, "\\U%08x", c);
    }

    /**
     * urllib.parse.unquote's loop: each run of ASCII characters is percent-decoded to bytes and decoded with
     * {@code decode}; other characters are kept as they are. A "+" stays a "+": Werkzeug calls unquote, not
     * unquote_plus (werkzeug 3.1.9 http.py:17, 600), so java.net.URLDecoder, which makes it a space, can't be used.
     */
    public static String urlUnquote(String text, Function<byte[], String> decode) {
        if (text.indexOf('%') < 0) {
            return text;
        }
        var out = new StringBuilder();
        var runs = ASCII_RUNS.matcher(text);
        int last = 0;
        while (runs.find()) {
            out.append(text, last, runs.start());
            out.append(decode.apply(percentDecode(runs.group())));
            last = runs.end();
        }
        return out.append(text, last, text.length()).toString();
    }

    /** urllib.parse.unquote_to_bytes: %XX with two hex digits becomes a byte; anything else stays as it is. */
    public static byte[] percentDecode(String ascii) {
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

    /** The length of the well-formed UTF-8 sequence starting at i, or 0 when it isn't one. */
    public static int utf8SequenceLength(byte[] b, int i) {
        int n = utf8ExpectedLength(b[i] & 0xff);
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

    /** How many bytes from i form the maximal subpart of an ill-formed UTF-8 sequence (at least 1). */
    public static int utf8MaximalSubpart(byte[] b, int i) {
        int n = utf8ExpectedLength(b[i] & 0xff);
        if (n <= 1) {
            return 1;
        }
        int k = 1;
        while (k < n && i + k < b.length && continuationOk(b[i] & 0xff, k, b[i + k] & 0xff)) {
            k++;
        }
        return k;
    }

    private static int utf8ExpectedLength(int lead) {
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
                case 0xe0 -> low = 0xa0; // no overlong 3-byte forms
                case 0xed -> high = 0x9f; // no surrogates
                case 0xf0 -> low = 0x90; // no overlong 4-byte forms
                case 0xf4 -> high = 0x8f; // nothing above U+10FFFF
                default -> { }
            }
            return b >= low && b <= high;
        }
        return b >= 0x80 && b <= 0xbf;
    }
}
