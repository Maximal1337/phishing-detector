package phishdet.security;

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
 */
public final class SharedAccountAuthProvider implements AuthenticationProvider {

    private final OperatorCredentials credentials;

    public SharedAccountAuthProvider(OperatorCredentials credentials) {
        this.credentials = credentials;
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
        var expected = credentials.current()
                .orElseThrow(() -> new BadCredentialsException("Basic auth is off"));
        var user = String.valueOf(authentication.getPrincipal());
        var password = String.valueOf(authentication.getCredentials());
        if (!matches(user, password, expected)) {
            throw new BadCredentialsException("wrong credentials");
        }
        return UsernamePasswordAuthenticationToken.authenticated(user, null, List.of());
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return UsernamePasswordAuthenticationToken.class.isAssignableFrom(authentication);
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
