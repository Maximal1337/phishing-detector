package phishdet;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

import phishdet.config.Env;

/**
 * Settings the API doesn't support make it refuse to start, rather than run with less than its owner meant:
 * AUTH_SECRET_ARN and DB_SECRET_ARN, which name credentials in Secrets Manager that the API can't read, a DB_SSLMODE that
 * the driver doesn't know, a check of the database's certificate without the authority's own or the other way round, a
 * migrate job without a password for the API's login, and sign-in settings (COGNITO_*, COOKIE_KEY) that are incomplete or
 * unsafe. No reason repeats a value.
 */
public final class StartupGuard {

    private static final List<String> COGNITO = List.of("COGNITO_REGION", "COGNITO_USER_POOL_ID", "COGNITO_CLIENT_ID",
            "COGNITO_ISSUER", "COGNITO_JWKS_URL");
    /** The driver's values, in any case. An unknown one would only show as a database that never answers. */
    private static final List<String> SSL_MODES = List.of("disable", "allow", "prefer", "require", "verify-ca", "verify-full");
    /** About 256 random bits from "openssl rand -base64 32" or from Terraform's letters and digits. */
    private static final Pattern COOKIE_KEY = Pattern.compile("[A-Za-z0-9+/=_-]{43,}");

    private StartupGuard() {
    }

    /** The three ways to start the image (PhishdetApplication). */
    public enum Job { API, MIGRATE, FIRST_ADMIN }

    /** Why the image must not start as this job with this environment, if it mustn't. */
    public static Optional<String> refusal(Env env, Job job) {
        for (var name : List.of("AUTH_SECRET_ARN", "DB_SECRET_ARN")) {
            if (env.isSet(name)) {
                return Optional.of(name + " is set, but the API reads no secrets by itself; set DB_USER and DB_PASSWORD,"
                        + " and the COGNITO_* settings for sign-in");
            }
        }
        var sslMode = env.get("DB_SSLMODE", "prefer").toLowerCase(Locale.ROOT);
        if (!SSL_MODES.contains(sslMode)) {
            return Optional.of("DB_SSLMODE must be one of " + String.join(", ", SSL_MODES));
        }
        boolean checksTheDatabase = sslMode.startsWith("verify-");
        if (!checksTheDatabase && env.isSet("DB_SSLROOTCERT")) {
            return Optional.of("DB_SSLROOTCERT is set, but only DB_SSLMODE verify-ca and verify-full check the certificate");
        }
        if (checksTheDatabase && !hasCertificates(env.get("DB_SSLROOTCERT", ""))) {
            return Optional.of("DB_SSLMODE verify-ca and verify-full need DB_SSLROOTCERT: a readable file with the certificates"
                    + " of the database's authority");
        }
        if (job == Job.MIGRATE && !env.isSet("APP_DB_PASSWORD")) {
            return Optional.of("the migrate job needs APP_DB_PASSWORD, the password for the API's database login");
        }
        return signIn(env, job == Job.FIRST_ADMIN);
    }

    /** Without this check the API would start and only report the history unavailable, scan after scan. */
    private static boolean hasCertificates(String file) {
        try (var in = Files.newInputStream(Path.of(file))) {
            return !CertificateFactory.getInstance("X.509").generateCertificates(in).isEmpty();
        } catch (IOException | CertificateException unreadable) {
            return false;
        }
    }

    private static Optional<String> signIn(Env env, boolean firstAdmin) {
        var missing = COGNITO.stream().filter(name -> !env.isSet(name)).toList();
        // The first-admin job sets no cookie: it gets no COOKIE_KEY and doesn't look at one.
        boolean anything = missing.size() < COGNITO.size() || env.isSet("COGNITO_ENDPOINT") || !firstAdmin && env.isSet("COOKIE_KEY");
        if (!anything && !firstAdmin) {
            return maxAge(env); // sign-in isn't configured at all
        }
        if (!missing.isEmpty()) {
            return Optional.of("sign-in needs all of its settings; missing: " + String.join(", ", missing));
        }
        if (!firstAdmin && !COOKIE_KEY.matcher(env.get("COOKIE_KEY", "")).matches()) {
            return Optional.of("COOKIE_KEY must be at least 43 characters, only letters, digits and + / = _ -");
        }
        if (!env.get("COGNITO_USER_POOL_ID", "").startsWith(env.get("COGNITO_REGION", "") + "_")) {
            return Optional.of("COGNITO_USER_POOL_ID must start with COGNITO_REGION and _");
        }
        if (!env.get("COGNITO_ISSUER", "").endsWith("/" + env.get("COGNITO_USER_POOL_ID", ""))) {
            return Optional.of("COGNITO_ISSUER must end with / and COGNITO_USER_POOL_ID");
        }
        boolean standIn = env.isSet("COGNITO_ENDPOINT");
        if (!standIn && !env.get("COGNITO_JWKS_URL", "").startsWith("https://")) {
            return Optional.of("COGNITO_JWKS_URL must be https, except with the local stand-in (COGNITO_ENDPOINT)");
        }
        if (standIn && env.isSet("ECS_CONTAINER_METADATA_URI_V4")) { // anybody can sign tokens with the stand-in's key
            return Optional.of("COGNITO_ENDPOINT is for the local stand-in only, never on ECS");
        }
        return maxAge(env);
    }

    private static Optional<String> maxAge(Env env) {
        try {
            int seconds = Integer.parseInt(env.get("ACCESS_TOKEN_MAX_AGE", "300"));
            if (seconds >= 10 && seconds <= 300) {
                return Optional.empty();
            }
        } catch (NumberFormatException notANumber) {
            // refused below
        }
        return Optional.of("ACCESS_TOKEN_MAX_AGE must be 10 to 300 seconds");
    }
}
