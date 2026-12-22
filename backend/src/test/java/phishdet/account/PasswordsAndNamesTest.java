package phishdet.account;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.List;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import phishdet.account.Names.Person;
import phishdet.account.Names.RoleGroup;
import phishdet.testing.FakeCognito;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AdminInitiateAuthRequest;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AdminRespondToAuthChallengeRequest;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AdminSetUserPasswordRequest;

/** What a password and a name may look like. */
class PasswordsAndNamesTest {

    private static final String LENGTH = "the new password must be 15 to 64 characters";
    private static final String SPACE = "the new password must not start or end with a space";

    @ParameterizedTest
    @ValueSource(ints = {15, 64})
    void fifteenToSixtyFourCharactersAreKept(int length) {
        assertThat(Passwords.problem("a".repeat(length))).isEmpty();
        assertThat(Passwords.problem("\uD83D\uDC1F".repeat(length))).as("an emoji is one character").isEmpty();
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 14, 65, 256})
    void fewerOrMoreAreRefused(int length) {
        assertThat(Passwords.problem("a".repeat(length))).contains(LENGTH);
    }

    @Test
    void theOtherRules() {
        assertThat(Passwords.problem("")).contains(LENGTH);
        assertThat(Passwords.problem("a".repeat(257))).contains("the new password is too long");
        assertThat(Passwords.problem("\uD83D\uDC1F".repeat(14))).as("14 emoji, 28 Java chars").contains(LENGTH);
        assertThat(Passwords.problem(" a horse and a battery")).contains(SPACE);
        assertThat(Passwords.problem("a horse and a battery\u00A0")).as("a no-break space").contains(SPACE);
        assertThat(Passwords.problem("a horse and a battery")).as("spaces inside").isEmpty();
        assertThat(Passwords.problem("a horse and a battery", "a horse and a battery"))
                .contains("the new password must differ from the old one");
        assertThat(Passwords.problem("a horse and a batter\u00E9", "a horse and a battere\u0301"))
                .as("the same letters, composed and decomposed").contains("the new password must differ from the old one");
        assertThat(Passwords.problem("a horse and a battery", "another password")).isEmpty();
    }

    @Test
    void aPasswordNoAccountCanHaveNeedsNoCall() {
        assertThat(Passwords.possible("")).isFalse();
        assertThat(Passwords.possible("a".repeat(257))).isFalse();
        assertThat(Passwords.possible("a".repeat(256))).isTrue();
        assertThat(Passwords.possible("x")).as("too short to choose, but it may be typed").isTrue();
    }

    /** The same letters typed on a Mac (decomposed) and on a phone (composed) reach Cognito as one password. */
    @Test
    void everyPasswordGoesToCognitoInOneForm() {
        var fake = new FakeCognito();
        var cognito = new Cognito(fake, "pool", "client", Duration.ofSeconds(2));
        var decomposed = "cafe\u0301 au lait, s'il vous plai\u0302t";
        var composed = "caf\u00E9 au lait, s'il vous pla\u00EEt";
        try (var calls = cognito.forSignIn("r1")) {
            calls.signIn("anna@acme", decomposed);
            calls.chooseFirstPassword("anna@acme", new Cognito.NewPasswordRequired("s"), decomposed);
            calls.setPassword("anna@acme", decomposed, true);
            calls.createUser("ben@acme", decomposed);
        }
        assertThat(fake.requests(AdminInitiateAuthRequest.class).getFirst().authParameters()).containsEntry("PASSWORD", composed);
        assertThat(fake.requests(AdminRespondToAuthChallengeRequest.class).getFirst().challengeResponses())
                .containsEntry("NEW_PASSWORD", composed);
        assertThat(fake.requests(AdminSetUserPasswordRequest.class).getFirst().password()).isEqualTo(composed);
        assertThat(fake.requests(software.amazon.awssdk.services.cognitoidentityprovider.model.AdminCreateUserRequest.class)
                .getFirst().temporaryPassword()).isEqualTo(composed);
    }

    @Test
    void aTemporaryPasswordIsRandomAndKeepsTheRules() {
        var made = IntStream.range(0, 200).mapToObj(i -> Passwords.temporary()).toList();
        assertThat(made).doesNotHaveDuplicates().allMatch(p -> p.matches("[a-km-np-z2-9]{20}"))
                .allMatch(p -> Passwords.problem(p).isEmpty());
    }

    @Test
    void aTypedNameIsTrimmedAndLowerCased() {
        assertThat(Names.typed("  Anna@ACME ")).contains(new Person("anna", "acme"));
        assertThat(Names.typed("anna.b-c_d@acme-2")).contains(new Person("anna.b-c_d", "acme-2"));
        assertThat(Names.exact("Anna@acme")).as("a token's name is exact").isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "anna", "@acme", "anna@", "anna@acme@x", "anna@ac:me", "an na@acme", ".anna@acme", "anna@-acme",
            "anna@acme.org", "anna@acme\n", "\u0430nna@acme", "abcdefghijklmnopqrstuvwxyz0123456@acme"})
    void anythingElseIsNoName(String text) {
        assertThat(Names.exact(text)).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({"acme:employee,EMPLOYEE", "acme:analyst,ANALYST", "acme:admin,ADMIN"})
    void aRoleGroup(String group, Role role) {
        assertThat(Names.roleGroup(group)).contains(new RoleGroup("acme", role));
        assertThat(Names.group("acme", role)).isEqualTo(group);
    }

    @ParameterizedTest
    @ValueSource(strings = {"acme", "acme:owner", "acme:ADMIN", ":admin", "acme:admin:x", "Acme:admin", "acme:"})
    void anyOtherGroupIsNoRole(String group) {
        assertThat(Names.roleGroup(group)).isEmpty();
    }

    @Test
    void aRoleIncludesTheOnesBeforeIt() {
        assertThat(Role.EMPLOYEE.authorities()).isEqualTo(List.of("ROLE_EMPLOYEE"));
        assertThat(Role.ANALYST.authorities()).isEqualTo(List.of("ROLE_EMPLOYEE", "ROLE_ANALYST"));
        assertThat(Role.ADMIN.authorities()).isEqualTo(List.of("ROLE_EMPLOYEE", "ROLE_ANALYST", "ROLE_ADMIN"));
    }
}
