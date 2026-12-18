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
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;

import phishdet.StartupGuard;
import phishdet.config.Env;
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
    void theProviderAsksTheSourceEveryTimeAndRefusesWrongCredentials() {
        var asked = new AtomicInteger();
        OperatorCredentials source = () -> {
            asked.incrementAndGet();
            return Optional.of(new BasicCredentials("reviewer", "pw"));
        };
        var provider = new SharedAccountAuthProvider(source);
        assertThat(provider.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("reviewer", "pw")).isAuthenticated()).isTrue();
        assertThatThrownBy(() -> provider.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("reviewer", "x")))
                .isInstanceOf(BadCredentialsException.class);
        assertThat(asked.get()).isEqualTo(2); // a rotated secret would be seen on the next request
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
