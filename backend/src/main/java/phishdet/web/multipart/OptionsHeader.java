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
 * Ported from Werkzeug 3.1.9 werkzeug/http.py (parse_options_header, unquote_header_value); changed: ported to Java.
 */
package phishdet.web.multipart;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * A header value with {@code key=value} parameters after semicolons, as Werkzeug's parse_options_header reads it: the
 * Content-Type of a request ("multipart/form-data; boundary=x") and of a part, and a part's Content-Disposition
 * ("form-data; name="text""). Invalid parameters are skipped; RFC 2231 charsets and continuations are decoded.
 *
 * <p>Python's regexes here use re.ASCII, so \w is [A-Za-z0-9_] and \d is [0-9], as in Java. UNIX_LINES makes "." and
 * "$" treat only "\n" as a line break, as Python's do.
 */
public record OptionsHeader(String value, Map<String, String> options) {

    /** A token character (RFC 9110): werkzeug 3.1.9 http.py:440, 443. */
    private static final String TOKEN_CHAR = "[\\w!#$%\\&'*+\\-.^`|~]";
    /**
     * A token character without the single quote, which separates an RFC 2231 charset: werkzeug 3.1.9 http.py:447-448.
     */
    private static final String CHARSET_CHAR = "[\\w!#$%\\&*+\\-.^`|~]";

    // werkzeug 3.1.9 http.py:440: a parameter's key and "=".
    private static final Pattern PARAMETER_KEY = Pattern.compile("(" + TOKEN_CHAR + "+)=");
    // werkzeug 3.1.9 http.py:442: RFC 2231 markers at the end of a key: "*N" (a continuation) and "*" (a charset).
    private static final Pattern PARAMETER_MARK = Pattern.compile("(?:\\*(\\d+))?(\\*)?$", Pattern.UNIX_LINES);
    // werkzeug 3.1.9 http.py:443: an unquoted value.
    private static final Pattern PARAMETER_TOKEN_VALUE = Pattern.compile(TOKEN_CHAR + "+");
    // werkzeug 3.1.9 http.py:445-452: charset'language'percent-encoded-value.
    private static final Pattern CHARSET_VALUE = Pattern.compile(
            "(" + CHARSET_CHAR + "*)'" + CHARSET_CHAR + "*'(" + TOKEN_CHAR + "+)$", Pattern.UNIX_LINES);
    // werkzeug 3.1.9 http.py:453: the semicolon before the next parameter, and the spaces after it.
    private static final Pattern PARAMETER_DELIMITER = Pattern.compile(";[ \\t]*");
    // werkzeug 3.1.9 http.py:173: a backslash escape in a quoted value.
    private static final Pattern UNSLASH = Pattern.compile("\\\\(.)", Pattern.UNIX_LINES);

    public OptionsHeader {
        options = Map.copyOf(options);
    }

    /** werkzeug 3.1.9 http.py:456-631, parse_options_header. A null header is ("", {}). */
    public static OptionsHeader parse(String header) {
        if (header == null) { // werkzeug 3.1.9 http.py:513-514
            return new OptionsHeader("", Map.of());
        }
        // werkzeug 3.1.9 http.py:516-522: the value is what comes before the first ";"; no parameters without a value
        // or a rest.
        int semicolon = header.indexOf(';');
        var value = strip(semicolon < 0 ? header : header.substring(0, semicolon));
        var rest = strip(semicolon < 0 ? "" : header.substring(semicolon + 1));
        if (value.isEmpty() || rest.isEmpty()) {
            return new OptionsHeader(value, Map.of());
        }
        return new OptionsHeader(value, process(collect(rest)));
    }

    /**
     * werkzeug 3.1.9 http.py:524-563: every valid key=value part, in order, the value still raw (quotes and escapes
     * kept).
     */
    private static List<String[]> collect(String rest) {
        var parts = new ArrayList<String[]>();
        int scanPos = 0;
        int length = rest.length();
        scan:
        while (scanPos < length) {
            var key = PARAMETER_KEY.matcher(rest).region(scanPos, length);
            if (key.lookingAt()) { // werkzeug 3.1.9 http.py:530-532: a key, lower-cased
                var pk = key.group(1).toLowerCase(Locale.ROOT);
                scanPos = key.end();
                var token = PARAMETER_TOKEN_VALUE.matcher(rest).region(scanPos, length);
                if (token.lookingAt()) { // werkzeug 3.1.9 http.py:535-536: the value is a token
                    parts.add(new String[] {pk, token.group()});
                } else if (rest.startsWith("\"", scanPos)) { // werkzeug 3.1.9 http.py:539-557: or a quoted string
                    int quotePos = scanPos + 1;
                    while (true) {
                        if (quotePos >= length) {
                            break scan; // werkzeug 3.1.9 http.py:555-557: no closing quote, stop reading parameters
                        }
                        if (rest.startsWith("\\\\", quotePos) || rest.startsWith("\\\"", quotePos)) {
                            quotePos += 2; // werkzeug 3.1.9 http.py:543-545: an escaped backslash or quote
                        } else if (rest.startsWith("\"", quotePos)) {
                            // werkzeug 3.1.9 http.py:546-551: the closing quote; the value keeps its quotes
                            quotePos += 1;
                            parts.add(new String[] {pk, rest.substring(scanPos, quotePos)});
                            scanPos = quotePos;
                            break;
                        } else {
                            quotePos += 1; // werkzeug 3.1.9 http.py:552-554
                        }
                    }
                }
            }
            // werkzeug 3.1.9 http.py:559-563: go on after the next ";" and its spaces, wherever it is; stop when there
            // is none.
            var delimiter = PARAMETER_DELIMITER.matcher(rest);
            if (!delimiter.find(scanPos)) {
                break;
            }
            scanPos = delimiter.end();
        }
        return parts;
    }

    /** werkzeug 3.1.9 http.py:565-631: RFC 2231 markers, charsets and continuations, and unquoting. */
    private static Map<String, String> process(List<String[]> parts) {
        var options = new LinkedHashMap<String, String>();
        var continuations = new LinkedHashMap<String, List<String>>();
        var continuationEncodings = new LinkedHashMap<String, String>();
        for (var part : parts) {
            var pk = part[0];
            var pv = part[1];
            String encoding = null;
            boolean hasContinuation = false;
            boolean hasCharset = false;
            // werkzeug 3.1.9 http.py:576-581: strip "*N" and "*" from the end of the key, if it has them.
            var mark = PARAMETER_MARK.matcher(pk);
            if (mark.find() && mark.end() - mark.start() > 0) {
                hasContinuation = mark.group(1) != null;
                hasCharset = mark.group(2) != null;
                pk = pk.substring(0, mark.start());
            }
            if (hasCharset) {
                // werkzeug 3.1.9 http.py:584-589: key*=charset'lang'value; the value stays percent-encoded until
                // decoded below.
                var charset = CHARSET_VALUE.matcher(pv);
                if (charset.lookingAt()) {
                    encoding = charset.group(1).toLowerCase(Locale.ROOT);
                    pv = charset.group(2);
                }
                // werkzeug 3.1.9 http.py:591-593: a continuation without a charset uses its key's earlier one.
                if ((encoding == null || encoding.isEmpty()) && hasContinuation) {
                    encoding = continuationEncodings.get(pk);
                }
                // werkzeug 3.1.9 http.py:595-600: only the safe charsets are decoded (invalid bytes replaced); others
                // stay encoded.
                if (encoding != null && PythonCodecs.SAFE_CHARSETS.contains(encoding)) {
                    var charsetName = encoding;
                    pv = PythonCodecs.urlUnquote(pv, bytes -> PythonCodecs.decode(bytes, charsetName));
                }
            } else {
                // werkzeug 3.1.9 http.py:601-604: drop the quotes and backslash escapes; %22 (the HTML Standard's
                // quote) is a quote.
                pv = unquoteHeaderValue(pv).replace("%22", "\"");
            }
            if (hasContinuation) {
                // werkzeug 3.1.9 http.py:607-621: key*0=a; key*1=b becomes key=ab, in the order they come.
                options.remove(pk);
                continuations.computeIfAbsent(pk, k -> new ArrayList<>()).add(pv);
                if (encoding != null && !encoding.isEmpty()) {
                    continuationEncodings.put(pk, encoding);
                }
            } else {
                // werkzeug 3.1.9 http.py:622-628: a plain key replaces an earlier continuation of the same key.
                if (continuations.containsKey(pk)) {
                    continuations.remove(pk);
                    continuationEncodings.remove(pk);
                }
                options.put(pk, pv);
            }
        }
        continuations.forEach((pk, values) -> options.put(pk, String.join("", values))); // werkzeug 3.1.9 http.py:630
        return options;
    }

    /** werkzeug 3.1.9 http.py:176-191: a value in double quotes loses them and its backslash escapes. */
    static String unquoteHeaderValue(String value) {
        if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
            return UNSLASH.matcher(value.substring(1, value.length() - 1)).replaceAll("$1");
        }
        return value;
    }

    /** Python's str.strip(" \t"): spaces and tabs only. */
    private static String strip(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && (s.charAt(start) == ' ' || s.charAt(start) == '\t')) {
            start++;
        }
        while (end > start && (s.charAt(end - 1) == ' ' || s.charAt(end - 1) == '\t')) {
            end--;
        }
        return s.substring(start, end);
    }
}
