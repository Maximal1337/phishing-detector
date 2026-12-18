package phishdet;

import java.util.Optional;

import phishdet.config.Env;

/**
 * Settings that phase 1 doesn't support make the API refuse to start (difference 11). Today's app reads the Basic-auth
 * and database credentials from Secrets Manager when these are set (webapp/credentials.py); the Java API gets that
 * provider with the AWS track, and until then it must not silently fall back to environment variables.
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
