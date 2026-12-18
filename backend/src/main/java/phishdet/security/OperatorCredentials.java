package phishdet.security;

import java.util.Optional;

/**
 * Where the shared operator account comes from. Phase 1 has one source, the environment
 * ({@link EnvOperatorCredentials}); the Secrets Manager provider of the AWS track implements this too.
 *
 * <p>{@link #current()} is asked on every request, so a rotated secret is picked up. A source that throws makes the
 * request fail closed with 503 (webapp/__init__.py:126-130).
 */
public interface OperatorCredentials {

    /** The expected user name and password, or empty when Basic auth is off (local runs only). */
    Optional<BasicCredentials> current();

    record BasicCredentials(String user, String password) {
        @Override
        public String toString() {
            return "BasicCredentials[user=" + user + ", password=(hidden)]";
        }
    }
}
