package phishdet.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.mock.env.MockEnvironment;

import phishdet.log.EventLog;
import phishdet.testing.StuckServer;
import software.amazon.awssdk.services.cognitoidentityprovider.CognitoIdentityProviderClient;

/** The SDK's real client, as the API and the first-admin job get it. */
@Timeout(90)
class CognitoConfigTest {

    private static final String CLOSED = "http://127.0.0.1:1";

    private final CognitoConfig config = new CognitoConfig();
    private final AtomicInteger requests = new AtomicInteger();
    private HttpServer server;

    @AfterEach
    void stop() {
        System.clearProperty("aws.containerCredentialsFullUri");
        if (server != null) {
            server.stop(0);
        }
    }

    /** Answers everything with this and counts the requests. */
    private String serve(int status, String body) throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            requests.incrementAndGet();
            var bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private static Env standIn(String endpoint, String keys) {
        return new Env(Map.of("COGNITO_REGION", "eu-north-1", "COGNITO_USER_POOL_ID", "eu-north-1_Test", "COGNITO_CLIENT_ID", "client",
                "COGNITO_ENDPOINT", endpoint, "COGNITO_JWKS_URL", keys));
    }

    private static MockEnvironment profile(String name) {
        var spring = new MockEnvironment();
        spring.setActiveProfiles(name);
        return spring;
    }

    private static final MockEnvironment API = new MockEnvironment();
    private static final MockEnvironment JOB = profile("first-admin");

    private CognitoIdentityProviderClient client(Env env, MockEnvironment as) {
        try (var log = EventLog.capture()) {
            var client = config.cognitoClient(env, as);
            assertThat(log.events("sign_in_warmed_up")).hasSize(as == API ? 1 : 0);
            return client;
        }
    }

    // --- the warm-up ---

    @Test
    void theApiAsksOnceForTheKeySetBeforeItsFirstRequest() throws Exception {
        try (var log = EventLog.capture(); var _ = config.cognitoClient(standIn(CLOSED, serve(200, "{}")), API)) {
            assertThat(requests).hasValue(1);
            assertThat(log.events("sign_in_warmed_up")).singleElement().satisfies(line -> {
                assertThat(line).containsOnlyKeys("event", "ts", "level", "duration_ms", "error").containsEntry("error", null);
                assertThat((Double) line.get("duration_ms")).isPositive();
            });
        }
    }

    @Test
    void theFirstAdminJobWarmsNothingUp() throws Exception {
        client(standIn(CLOSED, serve(200, "{}")), JOB).close();
        assertThat(requests).hasValue(0);
    }

    /** Refused, no address at all, an error of the server: the start goes on, and the log names no address. */
    @ParameterizedTest
    @CsvSource({"http://127.0.0.1:1/keys, ConnectException", "nonsense, IllegalArgumentException", "'', IllegalArgumentException",
            "500, IOException"})
    void nothingThatFailsInTheWarmUpStopsTheStart(String keys, String error) throws Exception {
        var url = keys.equals("500") ? serve(500, "secret") : keys;
        try (var log = EventLog.capture(); var client = config.cognitoClient(standIn(CLOSED, url), API)) {
            assertThat(client).isNotNull();
            assertThat(log.events("sign_in_warmed_up")).singleElement()
                    .satisfies(line -> assertThat(line).containsEntry("error", error).containsEntry("level", "INFO"));
            assertThat(log.lines().toString()).doesNotContain("127.0.0.1").doesNotContain("nonsense");
        }
    }

    @ParameterizedTest
    @CsvSource({"SAYS_NOTHING", "BYTE_BY_BYTE"})
    void aStuckKeySetDelaysTheStartByFiveSecondsAtMost(StuckServer.Behaviour behaviour) throws Exception {
        try (var stuck = new StuckServer(behaviour); var log = EventLog.capture()) {
            long start = System.nanoTime();
            config.cognitoClient(standIn(CLOSED, stuck.url()), API).close();
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(9));
            assertThat(log.events("sign_in_warmed_up")).hasSize(1);
        }
    }

    /** On AWS the credentials come from the container's own address; this one is made up. */
    @ParameterizedTest
    @CsvSource({"200", "500"})
    void theWarmUpFetchesTheCredentialsBeforeTheFirstCall(int status) throws Exception {
        System.setProperty("aws.containerCredentialsFullUri", serve(status, """
                {"AccessKeyId":"made-up","SecretAccessKey":"made-up","Token":"made-up","Expiration":"%s"}
                """.formatted(Instant.now().plus(Duration.ofHours(6)))));
        try (var client = client(new Env(Map.of("COGNITO_REGION", "eu-north-1", "COGNITO_JWKS_URL", CLOSED)), API)) {
            assertThat(requests).hasPositiveValue();
            if (status == 200) {
                client.serviceClientConfiguration().credentialsProvider().resolveIdentity().join();
                assertThat(requests).as("they are kept for the first call").hasValue(1);
            }
        }
    }
}
