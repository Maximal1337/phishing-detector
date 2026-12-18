package phishdet.security;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Reads an Authorization header exactly as today's app does (webapp/__init__.py:235-246), which differs from Spring
 * Security's own Basic parsing in ways the contract suite pins:
 * <ul>
 * <li>the scheme is the text before the first space, compared without case ("basic", "BASIC");</li>
 * <li>the rest is strict base64: only the alphabet, padding required, nothing after it, no extra spaces
 * (Python's b64decode(validate=True));</li>
 * <li>the decoded bytes must be valid UTF-8;</li>
 * <li>the user name ends at the first colon; the password may contain colons; no colon means an empty password.</li>
 * </ul>
 */
public final class BasicHeader {

    private static final Pattern STRICT_BASE64 =
            Pattern.compile("(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?");

    private BasicHeader() {
    }

    /** The user name and password in the header, or empty when it isn't readable Basic credentials. */
    public static Optional<OperatorCredentials.BasicCredentials> parse(String header) {
        if (header == null) {
            header = "";
        }
        int space = header.indexOf(' ');
        var scheme = space < 0 ? header : header.substring(0, space);
        var value = space < 0 ? "" : header.substring(space + 1);
        if (!scheme.toLowerCase(Locale.ROOT).equals("basic") || !STRICT_BASE64.matcher(value).matches()) {
            return Optional.empty();
        }
        String decoded;
        try {
            decoded = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(Base64.getDecoder().decode(value)))
                    .toString();
        } catch (CharacterCodingException | IllegalArgumentException notReadable) {
            return Optional.empty();
        }
        int colon = decoded.indexOf(':');
        return Optional.of(colon < 0
                ? new OperatorCredentials.BasicCredentials(decoded, "")
                : new OperatorCredentials.BasicCredentials(decoded.substring(0, colon), decoded.substring(colon + 1)));
    }
}
