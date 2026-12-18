package phishdet.web.multipart;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Python 3.13's codec results and error texts, as CPython gives them for the same bytes. */
class PythonCodecsTest {

    private static byte[] hex(String hex) {
        return HexFormat.of().parseHex(hex);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '"', value = {
        "6162ff|'utf-8' codec can't decode byte 0xff in position 2: invalid start byte|ab�",
        "c3|'utf-8' codec can't decode byte 0xc3 in position 0: unexpected end of data|�",
        "61e282|'utf-8' codec can't decode bytes in position 1-2: unexpected end of data|a�",
        "e241|'utf-8' codec can't decode byte 0xe2 in position 0: invalid continuation byte|�A",
        "f09041|'utf-8' codec can't decode bytes in position 0-1: invalid continuation byte|�A",
        "e08080|'utf-8' codec can't decode byte 0xe0 in position 0: invalid continuation byte|���",
        "eda080|'utf-8' codec can't decode byte 0xed in position 0: invalid continuation byte|���",
        "f4908080|'utf-8' codec can't decode byte 0xf4 in position 0: invalid continuation byte|����",
        "c0af|'utf-8' codec can't decode byte 0xc0 in position 0: invalid start byte|��",
        "6f6bf09f98|'utf-8' codec can't decode bytes in position 2-4: unexpected end of data|ok�"})
    void utf8ErrorsAreReportedAndReplacedAsPythonDoes(String bytes, String error, String replaced) {
        assertThatThrownBy(() -> PythonCodecs.decodeUtf8Strict(hex(bytes))).isInstanceOf(InvalidForm.class).hasMessage(error);
        assertThat(PythonCodecs.decode(hex(bytes), "utf-8")).isEqualTo(replaced);
    }

    @Test
    void wellFormedUtf8Decodes() {
        assertThat(PythonCodecs.decodeUtf8Strict(hex("47727cc3bc"))).isEqualTo("Gr|ü");
        assertThat(PythonCodecs.decodeUtf8Strict(hex("f09f9880"))).isEqualTo("😀");
    }

    @Test
    void asciiAndLatin1DecodeWithoutUtf8Rules() {
        assertThat(PythonCodecs.decode(hex("636166e920ff"), "iso-8859-1")).isEqualTo("café ÿ");
        assertThat(PythonCodecs.decode(hex("636166e920ff"), "ascii")).isEqualTo("caf� �"); // one per byte
        assertThat(PythonCodecs.decode(hex("e282ac"), "us-ascii")).isEqualTo("���");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '"', value = {
        "Bé|'ascii' codec can't encode character '\\xe9' in position 1: ordinal not in range(128)",
        "éè|'ascii' codec can't encode characters in position 0-1: ordinal not in range(128)",
        "a€b|'ascii' codec can't encode character '\\u20ac' in position 1: ordinal not in range(128)",
        "x😀|'ascii' codec can't encode character '\\U0001f600' in position 1: ordinal not in range(128)",
        "abéècê|'ascii' codec can't encode characters in position 2-3: ordinal not in range(128)"})
    void asciiEncodingErrorsAreReportedAsPythonDoes(String text, String error) {
        assertThatThrownBy(() -> PythonCodecs.encodeAscii(text)).isInstanceOf(InvalidForm.class).hasMessage(error);
    }

    @Test
    void percentDecodingKeepsWhatIsNotAnEscape() { // urllib.parse.unquote_to_bytes
        assertThat(PythonCodecs.percentDecode("a%41%4%zz%%41%")).isEqualTo("aA%4%zz%A%".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        assertThat(PythonCodecs.urlUnquote("é%41%C3%A9", bytes -> PythonCodecs.decode(bytes, "utf-8"))).isEqualTo("éAé");
    }

    /**
     * decodeUtf8Replacing checks the bytes first and lets the JDK decode well-formed ones in one step; that must give
     * exactly what the sequence-by-sequence path gives. Inputs: random code points as UTF-8 mixed with bytes that start,
     * continue or break sequences (seeded, so every run checks the same inputs).
     */
    @Test
    void theWellFormedShortcutGivesWhatTheSlowPathGives() {
        var random = new java.util.Random(2026);
        int[] odd = {0x80, 0x8f, 0x90, 0x9f, 0xa0, 0xbf, 0xc0, 0xc1, 0xc2, 0xdf, 0xe0, 0xed, 0xef, 0xf0, 0xf4, 0xf5, 0xff};
        int wellFormed = 0;
        for (int n = 0; n < 50_000; n++) {
            var out = new java.io.ByteArrayOutputStream();
            for (int token = random.nextInt(7); token > 0; token--) {
                if (random.nextInt(10) < 7) {
                    int codePoint = random.nextInt(4) == 0 ? random.nextInt(0x80) : random.nextInt(0x110000);
                    if (codePoint >= 0xd800 && codePoint <= 0xdfff) {
                        codePoint = 'x'; // a surrogate has no UTF-8 form
                    }
                    out.writeBytes(Character.toString(codePoint).getBytes(StandardCharsets.UTF_8));
                } else {
                    out.write(odd[random.nextInt(odd.length)]);
                }
            }
            var bytes = out.toByteArray();
            var label = HexFormat.of().formatHex(bytes);
            assertThat(PythonCodecs.decodeUtf8Replacing(bytes)).as(label).isEqualTo(PythonCodecs.decodeUtf8BySequence(bytes));
            assertThat(PythonCodecs.isWellFormedUtf8(bytes)).as(label).isEqualTo(jdkAccepts(bytes));
            wellFormed += PythonCodecs.isWellFormedUtf8(bytes) ? 1 : 0;
        }
        assertThat(wellFormed).as("inputs that took the shortcut").isBetween(5_000, 45_000);
    }

    private static boolean jdkAccepts(byte[] bytes) {
        try {
            StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)); // reports malformed input
            return true;
        } catch (java.nio.charset.CharacterCodingException malformed) {
            return false;
        }
    }
}
