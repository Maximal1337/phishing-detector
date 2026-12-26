package phishdet.config;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Lazy;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;

import phishdet.account.Cognito;
import phishdet.account.CognitoKeys;
import phishdet.account.Deadline;
import phishdet.account.SessionCookies;
import phishdet.account.Sessions;
import phishdet.account.TokenVerifier;
import phishdet.log.EventLog;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.ContainerCredentialsProvider;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.awscore.retry.AwsRetryStrategy;
import software.amazon.awssdk.core.client.config.ClientOverrideConfiguration;
import software.amazon.awssdk.http.urlconnection.UrlConnectionHttpClient;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cognitoidentityprovider.CognitoIdentityProviderClient;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AuthFlowType;

/** Amazon Cognito's client, the token check and the cookies, from their settings (StartupGuard has checked them). */
@Configuration
@Profile("!migrate")
@Lazy // built when first used: without the settings nothing here can be built, and nothing uses it
public class CognitoConfig {

    /** For a call of the API: somebody waits for it, and it holds a request thread and a place in a budget. */
    private static final Duration API_CALL = Duration.ofSeconds(2);
    /** For a call of the first-admin job: nobody waits, and one that is cut off can leave half an admin behind. */
    private static final Duration JOB_CALL = Duration.ofSeconds(10);

    /** StartupGuard lets the API start with all of the sign-in settings or with none. */
    static boolean isConfigured(Env env) {
        return env.isSet("COGNITO_USER_POOL_ID");
    }

    @Bean
    CognitoIdentityProviderClient cognitoClient(Env env, Environment spring) {
        if (env.isSet("COGNITO_ENDPOINT")) {
            EventLog.warn("sign_in_stand_in", "reason", "COGNITO_ENDPOINT is set: people sign in at the local stand-in");
        }
        var client = client(env, limit(spring));
        if (!isJob(spring)) {
            warmUp(client, env);
        }
        return client;
    }

    @Bean
    Cognito cognito(CognitoIdentityProviderClient client, Env env, Environment spring) {
        return new Cognito(client, env.get("COGNITO_USER_POOL_ID", ""), env.get("COGNITO_CLIENT_ID", ""), limit(spring));
    }

    private static Duration limit(Environment spring) {
        return isJob(spring) ? JOB_CALL : API_CALL;
    }

    private static boolean isJob(Environment spring) {
        return spring.matchesProfiles("first-admin");
    }

    /**
     * Lets the JVM load what a call needs before the API takes requests: on half a CPU a first call without it takes
     * longer than the 2 s it may. A call with made-up data to a closed port of this machine loads the SDK; a request for the
     * pool's public keys, whose answer is thrown away, does a first TLS handshake; then the client gets its credentials.
     * Nothing that goes wrong here stops the start, and the last two wait 5 s at most. Only the error of the request for
     * the keys is logged, by its class.
     */
    private static void warmUp(CognitoIdentityProviderClient client, Env env) {
        long start = System.nanoTime();
        attempt(() -> {
            var nobody = new Env(Map.of("COGNITO_REGION", env.get("COGNITO_REGION", ""), "COGNITO_ENDPOINT", "https://127.0.0.1:1"));
            try (var sdk = client(nobody, Duration.ofSeconds(20))) { // refused at once; the time is for a slow CPU
                return sdk.adminInitiateAuth(r -> r.userPoolId("none").clientId("none")
                        .authFlow(AuthFlowType.ADMIN_USER_PASSWORD_AUTH).authParameters(Map.of("USERNAME", "none", "PASSWORD", "none")));
            }
        });
        var error = attempt(() -> Deadline.call(Duration.ofSeconds(5), () -> {
            var keySet = URI.create(env.get("COGNITO_JWKS_URL", "")).toURL().openConnection();
            keySet.setConnectTimeout(1_000);
            keySet.getInputStream().close();
            return null;
        }));
        attempt(() -> Deadline.call(Duration.ofSeconds(5),
                () -> client.serviceClientConfiguration().credentialsProvider().resolveIdentity().join()));
        EventLog.info("sign_in_warmed_up", "duration_ms", Math.round((System.nanoTime() - start) / 1e5) / 10.0, "error", error);
    }

    /** The class of what went wrong, or null. */
    private static String attempt(Callable<?> step) {
        try {
            step.call();
            return null;
        } catch (Exception failed) {
            return EventLog.errorName(failed instanceof ExecutionException ? failed.getCause() : failed);
        }
    }

    /** {@code limit}: how long one call may take. Also used by the integration tests with their own Env. */
    public static CognitoIdentityProviderClient client(Env env, Duration limit) {
        var builder = CognitoIdentityProviderClient.builder()
                .region(Region.of(env.get("COGNITO_REGION", "")))
                .httpClientBuilder(UrlConnectionHttpClient.builder()
                        .connectionTimeout(Duration.ofSeconds(1)).socketTimeout(Duration.ofSeconds(2)))
                .overrideConfiguration(ClientOverrideConfiguration.builder()
                        .apiCallAttemptTimeout(limit).apiCallTimeout(limit)
                        // A repeated wrong password would count twice towards Cognito's lockout.
                        .retryStrategy(AwsRetryStrategy.doNotRetry()).build());
        if (env.isSet("COGNITO_ENDPOINT")) { // the stand-in checks no signature: any fixed values do
            return builder.endpointOverride(URI.create(env.get("COGNITO_ENDPOINT", "")))
                    .credentialsProvider(StaticCredentialsProvider.create(AwsBasicCredentials.create("stand-in", "stand-in")))
                    .build();
        }
        // The ECS task role and nothing else: no profile files, no instance metadata, no environment variables.
        return builder.credentialsProvider(ContainerCredentialsProvider.create()).build();
    }

    @Bean
    CognitoKeys cognitoKeys(Env env) {
        return new CognitoKeys(env.get("COGNITO_JWKS_URL", ""));
    }

    @Bean
    TokenVerifier tokenVerifier(CognitoKeys keys, Env env) {
        return new TokenVerifier(keys, env.get("COGNITO_ISSUER", ""), env.get("COGNITO_CLIENT_ID", ""),
                Duration.ofSeconds(Integer.parseInt(env.get("ACCESS_TOKEN_MAX_AGE", "300"))), Clock.systemUTC());
    }

    @Bean
    SessionCookies sessionCookies(Env env) {
        return new SessionCookies(env.get("COOKIE_KEY", ""));
    }

    @Bean
    Sessions sessions(TokenVerifier verifier, SessionCookies cookies) {
        return new Sessions(verifier, cookies);
    }
}
