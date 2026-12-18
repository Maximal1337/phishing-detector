package phishdet.web.multipart;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;

import org.junit.jupiter.api.Test;

/** parse_options_header (werkzeug 3.1.9 http.py:456-631); every expected value is what Werkzeug 3.1.9 returns. */
class OptionsHeaderTest {

    private static void assertParsed(String header, String value, Map<String, String> options) {
        var parsed = OptionsHeader.parse(header);
        assertThat(parsed.value()).as("value of %s", header).isEqualTo(value);
        assertThat(parsed.options()).as("options of %s", header).isEqualTo(options);
    }

    @Test
    void theValueIsBeforeTheFirstSemicolonWithSpacesAndTabsStripped() { // werkzeug 3.1.9 http.py:513-522
        assertParsed(null, "", Map.of());
        assertParsed("", "", Map.of());
        assertParsed("text/plain", "text/plain", Map.of());
        assertParsed("text/html;", "text/html", Map.of());
        assertParsed(" text/html ;  charset=UTF-8 ", "text/html", Map.of("charset", "UTF-8"));
        // The value keeps its case (Request.mimetype lower-cases it); keys are lower-cased, values are not.
        assertParsed("Multipart/Form-Data; Boundary=AbC", "Multipart/Form-Data", Map.of("boundary", "AbC"));
    }

    @Test
    void invalidPartsAreSkippedAndALaterKeyWins() { // werkzeug 3.1.9 http.py:524-563
        assertParsed("form-data; name=", "form-data", Map.of());
        assertParsed("form-data; \"name\"=x; name=y", "form-data", Map.of("name", "y"));
        assertParsed("form-data; junk; name=ok", "form-data", Map.of("name", "ok"));
        assertParsed("x; ;;  name=v", "x", Map.of("name", "v"));
        assertParsed("form-data; name=a b; x=1", "form-data", Map.of("name", "a", "x", "1")); // a token ends at a space
        assertParsed("x; a=1; A=2", "x", Map.of("a", "2"));
        // A quoted value without its closing quote ends the parameters (werkzeug 3.1.9 http.py:555-557).
        assertParsed("form-data; name=\"unclosed; filename=x", "form-data", Map.of());
    }

    @Test
    void quotedValuesLoseTheirQuotesAndEscapes() { // werkzeug 3.1.9 http.py:539-557, 601-604, 176-191
        assertParsed("form-data; name=\"te\\\"xt\"; filename=\"a\\\\b\"", "form-data", Map.of("name", "te\"xt", "filename", "a\\b"));
        assertParsed("form-data; filename=\"a%22b\"", "form-data", Map.of("filename", "a\"b")); // the HTML Standard's quote
        assertParsed("form-data; name=\"with; semicolon\"", "form-data", Map.of("name", "with; semicolon"));
        // A backslash escapes any character but "\n"; U+0085 is no line break to Python's ".".
        assertParsed("x; name=\"a\\\u0085b\"", "x", Map.of("name", "a\u0085b"));
    }

    @Test
    void rfc2231CharsetsAreDecodedOnlyWhenSafe() { // werkzeug 3.1.9 http.py:584-600
        assertParsed("form-data; filename*=UTF-8''%C3%A9t%C3%A9.eml", "form-data", Map.of("filename", "été.eml"));
        assertParsed("form-data; filename*=iso-8859-1'en'%E9", "form-data", Map.of("filename", "é"));
        assertParsed("form-data; filename*=us-ascii''%E9x", "form-data", Map.of("filename", "�x"));
        assertParsed("form-data; filename*=utf-8''%FF", "form-data", Map.of("filename", "�"));
        assertParsed("form-data; filename*=windows-1252''%E9", "form-data", Map.of("filename", "%E9")); // stays encoded
        assertParsed("form-data; filename*=\"quoted\"", "form-data", Map.of("filename", "\"quoted\"")); // no charset: as is
    }

    @Test
    void rfc2231ContinuationsAreJoinedInOrder() { // werkzeug 3.1.9 http.py:606-630
        // Each piece is decoded on its own: a UTF-8 sequence split between pieces becomes two U+FFFD.
        assertParsed("form-data; filename*0*=utf-8''a%C3; filename*1*=%A9b; filename*2=\"c d\"", "form-data",
                Map.of("filename", "a��bc d"));
        assertParsed("form-data; filename=plain; filename*0=a; filename*1=b", "form-data", Map.of("filename", "ab"));
        assertParsed("form-data; filename*0=a; filename=plain", "form-data", Map.of("filename", "plain"));
    }
}
