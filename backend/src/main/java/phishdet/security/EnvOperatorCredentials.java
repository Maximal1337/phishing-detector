package phishdet.security;

import java.util.Optional;

import phishdet.config.Env;

/**
 * BASIC_AUTH_USER and BASIC_AUTH_PASSWORD from the environment. As in webapp/credentials.py:53-54, auth is on only when
 * both are set; otherwise it is off and the API logs {@code auth_disabled} at start.
 */
public final class EnvOperatorCredentials implements OperatorCredentials {

    private final Optional<BasicCredentials> credentials;

    public EnvOperatorCredentials(Env env) {
        var user = env.get("BASIC_AUTH_USER", "");
        var password = env.get("BASIC_AUTH_PASSWORD", "");
        credentials = !user.isEmpty() && !password.isEmpty()
                ? Optional.of(new BasicCredentials(user, password))
                : Optional.empty();
    }

    @Override
    public Optional<BasicCredentials> current() {
        return credentials;
    }
}
