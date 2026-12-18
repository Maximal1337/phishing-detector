package phishdet.web.multipart;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import phishdet.web.RequestSizeLimitFilter;
import phishdet.web.ScanInput;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Every case of the shared case file, which scripts/make_multipart_cases.py writes by running Werkzeug 3.1.9 itself:
 * the port must give the same fields, files, "invalid" error text, or "too large" check (and field name). Each body
 * is read as Flask reads it under gunicorn: through LimitedStream, with or without a Content-Length. The file's
 * format is described at the top of that script.
 */
class MultipartWerkzeugCasesTest {

    static final String CASES = "/phishdet/web/multipart/werkzeug-cases.json";

    @TestFactory
    Stream<DynamicTest> everyCaseGivesWhatWerkzeugGives() throws IOException {
        JsonNode file;
        try (var in = MultipartWerkzeugCasesTest.class.getResourceAsStream(CASES)) {
            if (in == null) { // one skipped test with the reason, so every run's summary shows it
                return Stream.of(DynamicTest.dynamicTest("the case file", () -> Assumptions.abort(
                        "skipped: the case file " + CASES + " is absent (scripts/make_multipart_cases.py writes it)")));
            }
            file = JsonMapper.shared().readTree(in);
        }
        assertThat(file.path("werkzeug").asString()).isEqualTo("3.1.9");
        // The file must use the API's own limits, so the cases check the production settings.
        var limits = file.path("limits");
        assertThat(limits.path("max_content_length").asLong()).isEqualTo(RequestSizeLimitFilter.MAX_BODY_BYTES);
        assertThat(limits.path("max_form_memory_size").asInt()).isEqualTo(ScanInput.MAX_TEXT_FIELD_BYTES);
        assertThat(limits.path("max_form_parts").asInt()).isEqualTo(ScanInput.MAX_FORM_PARTS);
        assertThat(limits.path("buffer_size").asInt()).isEqualTo(MultiPartParser.BUFFER_SIZE);
        var cases = new ArrayList<JsonNode>();
        file.path("cases").forEach(cases::add);
        assertThat(cases).as("cases in %s", CASES).isNotEmpty();
        return cases.stream().map(c -> DynamicTest.dynamicTest(c.path("name").asString(), () -> check(c)));
    }

    private static void check(JsonNode c) {
        var body = body(c.path("body"));
        long contentLength = c.path("content_length").asBoolean() ? body.length : -1;
        var contentType = c.path("content_type").isNull() ? null : c.path("content_type").asString();
        var outcome = c.path("outcome").asString();
        var result = new Object[1];
        var thrown = catchThrowable(() -> result[0] = parse(contentType, body, contentLength));
        switch (outcome) {
            case "form" -> {
                assertThat(thrown).as("thrown").isNull();
                var form = (MultipartForm) result[0];
                var fields = new ArrayList<List<String>>();
                c.path("fields").forEach(f -> fields.add(Arrays.asList(text(f.get(0)), fieldValue(f.get(1)))));
                assertThat(multiDictOrder(form.fields().stream().map(f -> Arrays.asList(f.name(), f.value())).toList()))
                        .as("fields").isEqualTo(multiDictOrder(fields));
                var files = new ArrayList<List<String>>();
                c.path("files").forEach(f -> files.add(Arrays.asList(text(f.get(0)), text(f.get(1)), fileData(f.get(2)), text(f.get(3)))));
                assertThat(multiDictOrder(form.files().stream().map(f -> Arrays.asList(f.name(), f.filename(),
                        Base64.getEncoder().encodeToString(f.content()), f.contentType())).toList()))
                        .as("files").isEqualTo(multiDictOrder(files));
            }
            case "invalid" -> assertThat(thrown).as("invalid").isInstanceOf(InvalidForm.class)
                    .hasMessage(c.path("error").asString());
            case "too_large" -> {
                assertThat(thrown).as("too large").isInstanceOf(TooLarge.class);
                var tooLarge = (TooLarge) thrown;
                assertThat(tooLarge.reason().name().toLowerCase(Locale.ROOT)).as("reason").isEqualTo(c.path("reason").asString());
                if (tooLarge.reason() == TooLarge.Reason.FIELD) {
                    assertThat(tooLarge.field()).as("field").isEqualTo(text(c.path("field")));
                }
            }
            default -> throw new AssertionError("unknown outcome " + outcome);
        }
    }

    /**
     * What Flask's Request does with the body (werkzeug 3.1.9 wrappers/request.py:268-299), with a parser that isn't
     * silent.
     */
    static MultipartForm parse(String contentType, byte[] body, long contentLength) {
        var stream = LimitedStream.getInputStream(new ByteArrayInputStream(body), contentLength,
                RequestSizeLimitFilter.MAX_BODY_BYTES);
        var header = OptionsHeader.parse(contentType);
        var parser = new FormDataParser(ScanInput.MAX_TEXT_FIELD_BYTES, ScanInput.MAX_FORM_PARTS, false);
        return parser.parse(stream, header.value().toLowerCase(Locale.ROOT), header.options());
    }

    /**
     * Rows (name first) in the order Werkzeug's MultiDict lists them with items(multi=True): names in the order they
     * first appear, each name's values in part order. It keeps what the app can see (the first value of a name).
     */
    private static List<List<String>> multiDictOrder(List<List<String>> rows) {
        var byName = new LinkedHashMap<String, List<List<String>>>();
        rows.forEach(row -> byName.computeIfAbsent(row.getFirst(), name -> new ArrayList<>()).add(row));
        return byName.values().stream().flatMap(List::stream).toList();
    }

    /** The body's pieces: {"b64": ...} as they are, {"byte": b, "times": n} as n copies of b. */
    private static byte[] body(JsonNode pieces) {
        var out = new ByteArrayOutputStream();
        for (var piece : pieces) {
            if (piece.has("b64")) {
                out.writeBytes(Base64.getDecoder().decode(piece.path("b64").asString()));
            } else {
                var run = new byte[piece.path("times").asInt()];
                Arrays.fill(run, (byte) piece.path("byte").asInt());
                out.writeBytes(run);
            }
        }
        return out.toByteArray();
    }

    /** A field's text: a string, or, when longer than 4096 bytes, body pieces of its UTF-8 bytes. */
    private static String fieldValue(JsonNode node) {
        return node.isArray() ? new String(body(node), StandardCharsets.UTF_8) : node.asString();
    }

    /** A file's data as base64: a base64 string, or, when longer than 4096 bytes, body pieces of its bytes. */
    private static String fileData(JsonNode node) {
        return node.isArray() ? Base64.getEncoder().encodeToString(body(node)) : node.asString();
    }

    private static String text(JsonNode node) {
        return node == null || node.isNull() ? null : node.asString();
    }
}
