package phishdet.account;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.text.Normalizer;
import java.util.Optional;

/**
 * The rules for passwords. Cognito checks its own (at least 15 characters); these come first, for clear messages. Every
 * password goes to Cognito in Unicode's NFC form, so the same letters typed on a Mac and on a phone match.
 */
public final class Passwords {

    public static final int MIN_CHARACTERS = 15;
    public static final int MAX_CHARACTERS = 64;
    public static final int MAX_BYTES = 256;

    // 32 letters and digits without the pairs that look alike (l and 1, o and 0): 5 random bits each.
    private static final String ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789";
    private static final int TEMPORARY_CHARACTERS = 20;
    private static final SecureRandom RANDOM = new SecureRandom();

    private Passwords() {
    }

    public static String normalised(String typed) {
        return Normalizer.normalize(typed, Normalizer.Form.NFC);
    }

    /** False for a password no account can have, so a sign-in with it needs no call: empty, or over 256 bytes. */
    public static boolean possible(String typed) {
        return !typed.isEmpty() && bytes(normalised(typed)) <= MAX_BYTES;
    }

    /** Which rule a chosen password breaks, as the text the person sees; {@code old} is the one it replaces. */
    public static Optional<String> problem(String chosen, String old) {
        return problem(chosen).or(() -> normalised(chosen).equals(normalised(old))
                ? Optional.of("the new password must differ from the old one") : Optional.empty());
    }

    /** The rules that need no old password. */
    public static Optional<String> problem(String chosen) {
        var password = normalised(chosen);
        if (bytes(password) > MAX_BYTES) {
            return Optional.of("the new password is too long");
        }
        int characters = password.codePointCount(0, password.length()); // an emoji counts once, unlike in length()
        if (characters < MIN_CHARACTERS || characters > MAX_CHARACTERS) {
            return Optional.of("the new password must be 15 to 64 characters");
        }
        if (isSpace(password.codePointAt(0)) || isSpace(password.codePointBefore(password.length()))) {
            return Optional.of("the new password must not start or end with a space"); // Cognito refuses those
        }
        return Optional.empty();
    }

    /** A temporary password: 100 random bits, shown once and never stored here. */
    public static String temporary() {
        var password = new StringBuilder();
        for (int i = 0; i < TEMPORARY_CHARACTERS; i++) {
            password.append(ALPHABET.charAt(RANDOM.nextInt(ALPHABET.length())));
        }
        return password.toString();
    }

    private static boolean isSpace(int character) {
        return Character.isWhitespace(character) || Character.isSpaceChar(character); // the second: no-break spaces
    }

    private static int bytes(String password) {
        return password.getBytes(StandardCharsets.UTF_8).length;
    }
}
