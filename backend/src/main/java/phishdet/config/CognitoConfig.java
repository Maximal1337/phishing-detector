package phishdet.config;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Lazy;
import org.springframework.context.annotation.Profile;

import phishdet.account.Cognito;
import phishdet.account.CognitoKeys;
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

/** Amazon Cognito's client and the token check, from the COGNITO_* settings (StartupGuard has checked them). */
@Configuration
@Profile("!migrate")
@Lazy // built when first used: without the settings nothing here can be built, and nothing uses it
public class CognitoConfig {

    @Bean
    CognitoIdentityProviderClient cognitoClient(Env env) {
        if (env.isSet("COGNITO_ENDPOINT")) {
            EventLog.warn("sign_in_stand_in", "reason", "COGNITO_ENDPOINT is set: people sign in at the local stand-in");
        }
        return client(env);
    }

    /** Also used by the integration tests with their own Env. */
    public static CognitoIdentityProviderClient client(Env env) {
        var builder = CognitoIdentityProviderClient.builder()
                .region(Region.of(env.get("COGNITO_REGION", "")))
                .httpClientBuilder(UrlConnectionHttpClient.builder()
                        .connectionTimeout(Duration.ofSeconds(1)).socketTimeout(Duration.ofSeconds(2)))
                .overrideConfiguration(ClientOverrideConfiguration.builder()
                        .apiCallAttemptTimeout(Duration.ofSeconds(2)).apiCallTimeout(Duration.ofSeconds(2))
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
    Cognito cognito(CognitoIdentityProviderClient client, Env env) {
        return new Cognito(client, env.get("COGNITO_USER_POOL_ID", ""), env.get("COGNITO_CLIENT_ID", ""));
    }

    @Bean
    TokenVerifier tokenVerifier(Env env) {
        return new TokenVerifier(new CognitoKeys(env.get("COGNITO_JWKS_URL", "")), env.get("COGNITO_ISSUER", ""),
                env.get("COGNITO_CLIENT_ID", ""),
                Duration.ofSeconds(Integer.parseInt(env.get("ACCESS_TOKEN_MAX_AGE", "300"))), Clock.systemUTC());
    }
}
