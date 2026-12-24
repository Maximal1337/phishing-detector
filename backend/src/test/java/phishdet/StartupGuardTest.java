package phishdet;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import phishdet.StartupGuard.Job;
import phishdet.config.Env;

/** Which settings the image starts with. */
class StartupGuardTest {

    private static final String KEY = "k".repeat(43);

    /** Complete settings with these changes; an empty value takes the setting out. */
    private static Env env(String... changes) {
        var values = new HashMap<>(Map.of(
                "COGNITO_REGION", "eu-north-1", "COGNITO_USER_POOL_ID", "eu-north-1_Test", "COGNITO_CLIENT_ID", "client",
                "COGNITO_ISSUER", "https://cognito-idp.eu-north-1.amazonaws.com/eu-north-1_Test",
                "COGNITO_JWKS_URL", "https://cognito-idp.eu-north-1.amazonaws.com/eu-north-1_Test/.well-known/jwks.json",
                "COOKIE_KEY", KEY));
        for (int i = 0; i < changes.length; i += 2) {
            values.put(changes[i], changes[i + 1]);
        }
        values.values().removeIf(String::isEmpty);
        return new Env(values);
    }

    private static void refused(Env env, String about) {
        assertThat(StartupGuard.refusal(env, Job.API)).hasValueSatisfying(reason -> assertThat(reason).contains(about));
    }

    @Test
    void theEnvironmentPrintsOnlyItsNames() {
        assertThat(new Env(Map.of("DB_PASSWORD", "db-secret", "COOKIE_KEY", KEY, "DB_HOST", "10.0.0.5")).toString())
                .isEqualTo("Env[names=[COOKIE_KEY, DB_HOST, DB_PASSWORD]]");
    }

    @Test
    void aSecretsManagerSettingRefusesStart() {
        refused(env("AUTH_SECRET_ARN", "x"), "AUTH_SECRET_ARN");
        refused(env("DB_SECRET_ARN", "x"), "DB_SECRET_ARN");
    }

    @Test
    void checkingTheDatabasesCertificateNeedsItsAuthority(@TempDir Path files) throws IOException {
        var noCertificate = Files.writeString(files.resolve("ca.pem"), "not a certificate").toString();
        for (var mode : List.of("verify-ca", "verify-full", "VERIFY-FULL")) {
            refused(env("DB_SSLMODE", mode), "DB_SSLROOTCERT");
            refused(env("DB_SSLMODE", mode, "DB_SSLROOTCERT", files.resolve("missing.pem").toString()), "DB_SSLROOTCERT");
            refused(env("DB_SSLMODE", mode, "DB_SSLROOTCERT", files.toString()), "DB_SSLROOTCERT");
            refused(env("DB_SSLMODE", mode, "DB_SSLROOTCERT", noCertificate), "DB_SSLROOTCERT");
        }
    }

    @Test
    void anAuthorityThatNobodyWouldLookAtIsRefused() {
        refused(env("DB_SSLROOTCERT", "/app/rds-ca.pem"), "DB_SSLROOTCERT is set");
        refused(env("DB_SSLROOTCERT", "/app/rds-ca.pem", "DB_SSLMODE", "require"), "DB_SSLROOTCERT is set");
    }

    @ParameterizedTest
    @ValueSource(strings = {"verify_full", "verify-", "on", "true", " require", ""})
    void anSslModeThatTheDriverDoesNotKnowIsRefused(String mode) {
        for (var job : Job.values()) {
            assertThat(StartupGuard.refusal(new Env(Map.of("DB_SSLMODE", mode, "APP_DB_PASSWORD", "x")), job))
                    .contains("DB_SSLMODE must be one of disable, allow, prefer, require, verify-ca, verify-full");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"disable", "allow", "prefer", "require", "Require"})
    void theModesThatCheckNoCertificateNeedNothingMore(String mode) {
        assertThat(StartupGuard.refusal(env("DB_SSLMODE", mode), Job.API)).isEmpty();
    }

    @Test
    void theMigrateJobNeedsThePasswordOfTheApisLogin() {
        assertThat(StartupGuard.refusal(new Env(Map.of()), Job.MIGRATE)).hasValueSatisfying(
                reason -> assertThat(reason).contains("APP_DB_PASSWORD"));
        assertThat(StartupGuard.refusal(new Env(Map.of("APP_DB_PASSWORD", "x")), Job.MIGRATE)).isEmpty();
    }

    @Test
    void allOfTheSettingsOrNone() {
        assertThat(StartupGuard.refusal(env(), Job.API)).isEmpty();
        assertThat(StartupGuard.refusal(new Env(Map.of()), Job.API)).as("sign-in isn't configured").isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"COGNITO_REGION", "COGNITO_USER_POOL_ID", "COGNITO_CLIENT_ID", "COGNITO_ISSUER", "COGNITO_JWKS_URL"})
    void aMissingSettingIsNamed(String name) {
        refused(env(name, ""), name);
    }

    @Test
    void theCookieKeyAndTheCognitoSettingsNeedEachOther() {
        refused(env("COOKIE_KEY", ""), "COOKIE_KEY");
        refused(new Env(Map.of("COOKIE_KEY", KEY)), "COGNITO_REGION");
        refused(new Env(Map.of("COGNITO_ENDPOINT", "http://cognito:5000")), "COGNITO_REGION");
    }

    @Test
    void theCookieKeyIsLongAndPlain() {
        refused(env("COOKIE_KEY", "k".repeat(42)), "at least 43");
        refused(env("COOKIE_KEY", KEY + " k"), "at least 43");
        refused(env("COOKIE_KEY", KEY + "\u00E9"), "at least 43");
        assertThat(StartupGuard.refusal(env("COOKIE_KEY", KEY + "+/=_-"), Job.API)).isEmpty();
        assertThat(StartupGuard.refusal(env("COOKIE_KEY", "zz zz"), Job.API).orElseThrow()).doesNotContain("zz zz");
    }

    @Test
    void theFirstAdminJobNeedsNoCookieKeyButAllTheRest() {
        assertThat(StartupGuard.refusal(env("COOKIE_KEY", ""), Job.FIRST_ADMIN)).isEmpty();
        assertThat(StartupGuard.refusal(env("COOKIE_KEY", "short"), Job.FIRST_ADMIN)).as("not even read").isEmpty();
        assertThat(StartupGuard.refusal(env("COGNITO_ISSUER", ""), Job.FIRST_ADMIN)).isPresent();
        assertThat(StartupGuard.refusal(new Env(Map.of()), Job.FIRST_ADMIN)).isPresent();
    }

    @Test
    void theAddressesFitThePool() {
        refused(env("COGNITO_ISSUER", "https://cognito-idp.eu-north-1.amazonaws.com/eu-north-1_Other"), "COGNITO_ISSUER");
        refused(env("COGNITO_ISSUER", "https://cognito-idp.eu-north-1.amazonaws.com/eu-north-1_Test/"), "COGNITO_ISSUER");
        refused(env("COGNITO_REGION", "us-east-1"), "COGNITO_REGION");
        refused(env("COGNITO_JWKS_URL", "http://cognito:5000/keys"), "https");
        assertThat(StartupGuard.refusal(env("COGNITO_JWKS_URL", "http://cognito:5000/keys"), Job.FIRST_ADMIN)).as("the job too")
                .isPresent();
        assertThat(StartupGuard.refusal(env("COGNITO_JWKS_URL", "http://cognito:5000/keys", "COGNITO_ENDPOINT",
                "http://cognito:5000"), Job.API)).isEmpty();
    }

    @Test
    void theStandInIsNeverUsedOnEcs() {
        var standIn = env("COGNITO_ENDPOINT", "http://cognito:5000", "ECS_CONTAINER_METADATA_URI_V4", "http://169.254.170.2/v4/x");
        refused(standIn, "ECS");
        assertThat(StartupGuard.refusal(standIn, Job.FIRST_ADMIN)).as("the job too").isPresent();
        assertThat(StartupGuard.refusal(env("ECS_CONTAINER_METADATA_URI_V4", "http://169.254.170.2/v4/x"), Job.API)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"9", "301", "-30", "30s", "1e2"})
    void anAccessTokensAgeIsTenToThreeHundredSeconds(String age) {
        refused(env("ACCESS_TOKEN_MAX_AGE", age), "ACCESS_TOKEN_MAX_AGE");
    }

    @ParameterizedTest
    @ValueSource(strings = {"10", "30", "300"})
    void andTheEndsCount(String age) {
        assertThat(StartupGuard.refusal(env("ACCESS_TOKEN_MAX_AGE", age), Job.API)).isEmpty();
    }
}
