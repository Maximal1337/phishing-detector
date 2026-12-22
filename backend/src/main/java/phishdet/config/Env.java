package phishdet.config;

import java.util.Map;
import java.util.TreeSet;

/**
 * The process environment, the API's only source of settings. Values are read as they are, never through Spring's
 * placeholder resolution, so a password that contains "${" is taken literally. Tests pass their own map.
 *
 * <p>The names: APP_VERSION, BASIC_AUTH_USER,
 * BASIC_AUTH_PASSWORD, AUTH_SECRET_ARN, DB_HOST, DB_PORT, DB_NAME, DB_SSLMODE, DB_USER, DB_PASSWORD, DB_SECRET_ARN,
 * DB_MIGRATION_USER, DB_MIGRATION_PASSWORD, CACHE_URL, DETECTOR_URL. Sign-in: COGNITO_REGION, COGNITO_USER_POOL_ID,
 * COGNITO_CLIENT_ID, COGNITO_ISSUER, COGNITO_JWKS_URL, COGNITO_ENDPOINT (the local stand-in only), COOKIE_KEY,
 * ACCESS_TOKEN_MAX_AGE. The first-admin job: ORG_NAME, ORG_ADMIN, ORG_ADMIN_PASSWORD.
 */
public record Env(Map<String, String> values) {

    public Env {
        values = Map.copyOf(values);
    }

    public static Env system() {
        return new Env(System.getenv());
    }

    /** The value, or the fallback when the variable isn't set (an empty value is kept, as os.environ.get does). */
    public String get(String name, String fallback) {
        var value = values.get(name);
        return value == null ? fallback : value;
    }

    /** True when the variable is set to a non-empty value (Python's "if os.environ.get(name)"). */
    public boolean isSet(String name) {
        return !get(name, "").isEmpty();
    }

    /** The names only: the values hold DB_PASSWORD and BASIC_AUTH_PASSWORD, which no log line or message may show. */
    @Override
    public String toString() {
        return "Env[names=" + new TreeSet<>(values.keySet()) + "]";
    }
}
