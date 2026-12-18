package phishdet.security;

import java.io.Serial;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;

import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;

/**
 * Checks Basic credentials against the one shared operator account. Both the user name and the password are compared,
 * always both, in constant time over SHA-256 digests of their UTF-8 bytes, so neither timing nor length tells which
 * part was wrong (webapp/__init__.py:243-246).
 *
 * <p>It never asks the credentials source itself. BasicAuthFilter reads the source once per request, inside its
 * fail-closed guard, and passes the expected credentials in the {@link Attempt}. A second read here could fail on its
 * own, and that failure would escape as a 500 instead of the 503 auth_secret_unavailable.
 */
public final class SharedAccountAuthProvider implements AuthenticationProvider {

    /** One Basic login: what the header gave, and the expected credentials the filter read for this request. */
    public static final class Attempt extends UsernamePasswordAuthenticationToken {
        @Serial
        private static final long serialVersionUID = 1L;
        // Transient: the expected password is never written out with the token.
        private final transient OperatorCredentials.BasicCredentials expected;

        public Attempt(OperatorCredentials.BasicCredentials given, OperatorCredentials.BasicCredentials expected) {
            super(given.user(), given.password()); // not authenticated yet
            this.expected = expected;
        }
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
        if (!(authentication instanceof Attempt attempt) || attempt.expected == null) {
            throw new BadCredentialsException("not a shared-account login");
        }
        var user = String.valueOf(attempt.getPrincipal());
        var password = String.valueOf(attempt.getCredentials());
        if (!matches(user, password, attempt.expected)) {
            throw new BadCredentialsException("wrong credentials");
        }
        return UsernamePasswordAuthenticationToken.authenticated(user, null, List.of());
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return Attempt.class.isAssignableFrom(authentication);
    }

    static boolean matches(String user, String password, OperatorCredentials.BasicCredentials expected) {
        boolean userOk = MessageDigest.isEqual(sha256(user), sha256(expected.user()));
        boolean passwordOk = MessageDigest.isEqual(sha256(password), sha256(expected.password()));
        return userOk & passwordOk; // non-short-circuit: both parts are always compared
    }

    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible); // every JDK has SHA-256
        }
    }
}
