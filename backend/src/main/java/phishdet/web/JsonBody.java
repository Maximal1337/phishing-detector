package phishdet.web;

import java.io.IOException;
import java.util.Locale;
import java.util.Optional;

import org.springframework.http.HttpStatus;

import jakarta.servlet.http.HttpServletRequest;
import phishdet.web.multipart.ClientDisconnected;
import phishdet.web.multipart.OptionsHeader;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The small JSON body of an account call. Only application/json: an HTML form of another site can't send that. Fields
 * the call doesn't know are ignored.
 */
public final class JsonBody {

    static final int MAX_BYTES = 4_096;
    private static final JsonMapper JSON = JsonMapper.shared();

    /** The body can't be used; ApiErrors answers with the status and the message. */
    public static final class Unusable extends RuntimeException {
        private static final long serialVersionUID = 1L;
        final HttpStatus status;

        public Unusable(HttpStatus status, String message) {
            super(message, null, false, false);
            this.status = status;
        }
    }

    private final JsonNode fields;

    private JsonBody(JsonNode fields) {
        this.fields = fields;
    }

    public static JsonBody read(HttpServletRequest request) throws IOException {
        if (!"application/json".equals(OptionsHeader.parse(request.getContentType()).value().toLowerCase(Locale.ROOT))) {
            throw new Unusable(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "send JSON");
        }
        byte[] body;
        try {
            body = request.getInputStream().readNBytes(MAX_BYTES + 1); // one more than allowed: a chunked body names no length
        } catch (IOException cutShort) {
            throw new ClientDisconnected(cutShort);
        }
        if (body.length > MAX_BYTES) {
            throw new Unusable(HttpStatus.CONTENT_TOO_LARGE, "the request is too large");
        }
        try {
            return new JsonBody(JSON.readTree(body));
        } catch (JacksonException notJson) {
            throw wrong();
        }
    }

    /** A text field that must be there. */
    public String text(String name) {
        return textIfGiven(name).orElseThrow(JsonBody::wrong);
    }

    /** A text field that may be left out; any other type is wrong, null too. */
    public Optional<String> textIfGiven(String name) {
        if (!fields.has(name)) {
            return Optional.empty();
        }
        return Optional.of(fields.get(name)).filter(JsonNode::isString).map(JsonNode::stringValue)
                .or(() -> { throw wrong(); });
    }

    /** true or false, or nothing when it is left out; any other type is wrong. */
    public Optional<Boolean> flagIfGiven(String name) {
        if (!fields.has(name)) {
            return Optional.empty();
        }
        return Optional.of(fields.get(name)).filter(JsonNode::isBoolean).map(JsonNode::booleanValue)
                .or(() -> { throw wrong(); });
    }

    private static Unusable wrong() {
        return new Unusable(HttpStatus.BAD_REQUEST, "bad request");
    }
}
