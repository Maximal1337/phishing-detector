package phishdet;

import java.util.Optional;

import phishdet.config.Env;

/**
 * Settings the API doesn't support make it refuse to start: AUTH_SECRET_ARN and DB_SECRET_ARN name credentials in
 * Secrets Manager, which the API can't read yet, and it must not silently fall back to environment variables instead.
 */
public final class StartupGuard {

    private StartupGuard() {
    }

    /** Why the API must not start with this environment, if it mustn't. */
    public static Optional<String> refusal(Env env) {
        for (var name : new String[] {"AUTH_SECRET_ARN", "DB_SECRET_ARN"}) {
            if (!env.get(name, "").isEmpty()) {
                return Optional.of(name + " is set, but the Secrets Manager provider comes with the AWS track;"
                        + " use BASIC_AUTH_USER/BASIC_AUTH_PASSWORD and DB_USER/DB_PASSWORD");
            }
        }
        return Optional.empty();
    }
}
