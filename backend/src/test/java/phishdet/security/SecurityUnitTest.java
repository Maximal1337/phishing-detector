package phishdet.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import phishdet.StartupGuard;
import phishdet.config.Env;
import phishdet.log.EventLog;
import phishdet.security.OperatorCredentials.BasicCredentials;

/** The Basic header rules of webapp/__init__.py _authorized, the shared account check, and the credentials source. */
class SecurityUnitTest {

    private static String b64(String text) {
        return Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    @ParameterizedTest
    @ValueSource(strings = {"Basic", "basic", "BASIC", "bAsIc"})
    void theSchemeIsComparedWithoutCase(String scheme) {
        assertThat(BasicHeader.parse(scheme + " " + b64("reviewer:pw"))).contains(new BasicCredentials("reviewer", "pw"));
    }

    @Test
    void theUserNameEndsAtTheFirstColon() {
        assertThat(BasicHeader.parse("Basic " + b64("reviewer:a:b:c"))).contains(new BasicCredentials("reviewer", "a:b:c"));
        assertThat(BasicHeader.parse("Basic " + b64("no-colon"))).contains(new BasicCredentials("no-colon", ""));
    }

    @Test
    void base64MustBeStrict() {
        var valid = b64("reviewer:pw!"); // 12 bytes: no padding needed
        var padded = b64("reviewer:pw"); // 11 bytes: one "="
        assertThat(padded).endsWith("=");
        assertThat(BasicHeader.parse("Basic " + valid)).isPresent();
        assertThat(BasicHeader.parse("Basic " + padded)).isPresent();
        assertThat(BasicHeader.parse("Basic " + padded.replace("=", ""))).isEmpty(); // missing padding
        assertThat(BasicHeader.parse("Basic  " + padded)).isEmpty(); // two spaces
        assertThat(BasicHeader.parse("Basic " + padded + " ")).isEmpty(); // a trailing space
        assertThat(BasicHeader.parse("Basic !!!!")).isEmpty();
        assertThat(BasicHeader.parse("Basic " + padded + "AAAA")).isEmpty(); // data after the padding
        assertThat(BasicHeader.parse("Basic\t" + padded)).isEmpty(); // the scheme ends at a space only
    }

    @Test
    void otherSchemesAndMissingHeadersAreNotCredentials() {
        assertThat(BasicHeader.parse(null)).isEmpty();
        assertThat(BasicHeader.parse("")).isEmpty();
        assertThat(BasicHeader.parse("Bearer x")).isEmpty();
        assertThat(BasicHeader.parse("Basic")).contains(new BasicCredentials("", "")); // b64decode("") is b"" in Python
    }

    @Test
    void theCredentialsMustBeUtf8() {
        var bytes = "reviewer:pw".getBytes(StandardCharsets.UTF_8);
        var notUtf8 = new byte[bytes.length + 1];
        System.arraycopy(bytes, 0, notUtf8, 0, bytes.length);
        notUtf8[bytes.length] = (byte) 0xe9;
        assertThat(BasicHeader.parse("Basic " + Base64.getEncoder().encodeToString(notUtf8))).isEmpty();
        assertThat(BasicHeader.parse("Basic " + b64("prüfer:pässwort"))).contains(new BasicCredentials("prüfer", "pässwort"));
    }

    @Test
    void bothPartsMustMatch() {
        var expected = new BasicCredentials("reviewer", "correct horse");
        assertThat(SharedAccountAuthProvider.matches("reviewer", "correct horse", expected)).isTrue();
        assertThat(SharedAccountAuthProvider.matches("reviewer", "wrong", expected)).isFalse();
        assertThat(SharedAccountAuthProvider.matches("other", "correct horse", expected)).isFalse();
        assertThat(SharedAccountAuthProvider.matches("reviewer", "correct horse ", expected)).isFalse();
        assertThat(SharedAccountAuthProvider.matches("", "", expected)).isFalse();
    }

    @Test
    void theProviderComparesWithTheCredentialsTheFilterRead() {
        var provider = new SharedAccountAuthProvider();
        var expected = new BasicCredentials("reviewer", "pw");
        var result = provider.authenticate(new SharedAccountAuthProvider.Attempt(new BasicCredentials("reviewer", "pw"), expected));
        assertThat(result.isAuthenticated()).isTrue();
        assertThat(result.getCredentials()).isNull(); // the password isn't kept in the security context
        assertThatThrownBy(() -> provider.authenticate(new SharedAccountAuthProvider.Attempt(new BasicCredentials("reviewer", "x"),
                expected))).isInstanceOf(BadCredentialsException.class);
        // A token without the expected credentials is never accepted.
        assertThatThrownBy(() -> provider.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("reviewer", "pw")))
                .isInstanceOf(BadCredentialsException.class);
    }

    /**
     * The source is read once per request, inside the fail-closed guard: with a source that fails from its second call
     * on, the first request passes and the next one is the 503 auth_secret_unavailable, never a 500.
     */
    @Test
    void theFilterReadsTheSourceOncePerRequest() throws Exception {
        var calls = new AtomicInteger();
        OperatorCredentials source = () -> {
            if (calls.incrementAndGet() > 1) {
                throw new IllegalStateException("secret store unreachable");
            }
            return Optional.of(new BasicCredentials("reviewer", "pw"));
        };
        var filter = new BasicAuthFilter(source, new ProviderManager(new SharedAccountAuthProvider()),
                new JsonAuthenticationEntryPoint());
        try (var log = EventLog.capture()) {
            var chain = new MockFilterChain();
            filter.doFilter(request("Basic " + b64("reviewer:pw")), new MockHttpServletResponse(), chain);
            assertThat(chain.getRequest()).as("the request went on").isNotNull();
            assertThat(calls.get()).isEqualTo(1);
            var next = new MockHttpServletResponse();
            filter.doFilter(request("Basic " + b64("reviewer:pw")), next, new MockFilterChain());
            assertThat(calls.get()).isEqualTo(2); // asked again: a rotated secret is seen on the next request
            assertThat(next.getStatus()).isEqualTo(503);
            assertThat(next.getContentAsString()).isEqualTo("{\"error\":\"authentication is unavailable\"}");
            assertThat(log.events("auth_secret_unavailable")).singleElement()
                    .satisfies(e -> assertThat(e).containsEntry("error", "IllegalStateException"));
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    private static MockHttpServletRequest request(String authorization) {
        var request = new MockHttpServletRequest("GET", "/api/version");
        request.setServletPath("/api/version");
        request.addHeader("Authorization", authorization);
        return request;
    }

    @Test
    void theEnvironmentPrintsOnlyItsNames() {
        var env = new Env(Map.of("DB_PASSWORD", "db-secret", "BASIC_AUTH_PASSWORD", "auth-secret", "DB_HOST", "10.0.0.5"));
        assertThat(env.toString()).isEqualTo("Env[names=[BASIC_AUTH_PASSWORD, DB_HOST, DB_PASSWORD]]");
    }

    @Test
    void authIsOnOnlyWhenBothVariablesAreSet() {
        assertThat(new EnvOperatorCredentials(new Env(Map.of("BASIC_AUTH_USER", "u", "BASIC_AUTH_PASSWORD", "p"))).current())
                .contains(new BasicCredentials("u", "p"));
        assertThat(new EnvOperatorCredentials(new Env(Map.of("BASIC_AUTH_USER", "u"))).current()).isEmpty();
        assertThat(new EnvOperatorCredentials(new Env(Map.of("BASIC_AUTH_PASSWORD", "p"))).current()).isEmpty();
        assertThat(new EnvOperatorCredentials(new Env(Map.of())).current()).isEmpty();
        assertThat(new BasicCredentials("u", "secret").toString()).doesNotContain("secret");
    }

    @Test
    void aSecretsManagerSettingRefusesStart() { // difference 11
        assertThat(StartupGuard.refusal(new Env(Map.of()))).isEmpty();
        assertThat(StartupGuard.refusal(new Env(Map.of("AUTH_SECRET_ARN", "")))).isEmpty();
        assertThat(StartupGuard.refusal(new Env(Map.of("AUTH_SECRET_ARN", "x")))).hasValueSatisfying(r -> assertThat(r).contains("AUTH_SECRET_ARN"));
        assertThat(StartupGuard.refusal(new Env(Map.of("DB_SECRET_ARN", "x")))).hasValueSatisfying(r -> assertThat(r).contains("DB_SECRET_ARN"));
    }
}
