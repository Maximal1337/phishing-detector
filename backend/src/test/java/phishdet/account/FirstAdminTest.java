package phishdet.account;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import phishdet.config.Env;
import phishdet.log.EventLog;
import phishdet.testing.FakeCognito;
import software.amazon.awssdk.core.exception.ApiCallTimeoutException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.*;

/** The first-admin job against a fake Cognito: the order of its calls, and what each refusal says. */
class FirstAdminTest {

    private static final String PASSWORD = "Zq a temporary password zQ";
    private static final Map<String, String> ORG = Map.of("ORG_NAME", "acme", "ORG_ADMIN", "olga", "ORG_ADMIN_PASSWORD", PASSWORD);

    private final FakeCognito fake = new FakeCognito();

    private record Result(int exitCode, List<Map<String, Object>> lines) {
        Map<String, Object> last() {
            return lines.getLast();
        }
    }

    private Result run(Map<String, String> settings) {
        var job = new FirstAdmin(new Env(settings), new Cognito(fake, "pool", "client", Duration.ofSeconds(10)));
        try (var log = EventLog.capture()) {
            job.run(null);
            assertThat(log.lines().toString()).doesNotContain(PASSWORD).doesNotContain("olga");
            return new Result(job.getExitCode(), log.lines());
        }
    }

    private static Map<String, String> with(String name, String value) {
        var settings = new HashMap<>(ORG);
        settings.put(name, value);
        return settings;
    }

    @Test
    void itTurnsSessionTrackingOnBeforeAnythingElse() {
        var result = run(ORG);
        assertThat(result.exitCode()).isZero();
        assertThat(fake.operations()).containsExactly("SetUserPoolSessionConfiguration", "CreateGroup", "CreateGroup", "CreateGroup",
                "AdminCreateUser", "AdminAddUserToGroup");
        var tracking = fake.requests(SetUserPoolSessionConfigurationRequest.class).getFirst();
        assertThat(tracking.userSessionTracking()).isEqualTo(UserSessionTrackingType.ENABLED);
        assertThat(tracking.tokenSession().maxPerUser()).isEqualTo(20);
        assertThat(fake.requests(CreateGroupRequest.class)).extracting(CreateGroupRequest::groupName)
                .containsExactly("acme:employee", "acme:analyst", "acme:admin");
        assertThat(fake.requests(AdminAddUserToGroupRequest.class).getFirst().groupName()).isEqualTo("acme:admin");
        assertThat(result.lines().getFirst()).containsEntry("event", "session_tracking_on").containsEntry("max_per_user", 20);
        assertThat(result.last()).containsEntry("event", "organisation_ready").containsEntry("org", "acme")
                .containsEntry("groups_created", 3).containsEntry("admin_created", true);
    }

    @Test
    void aSecondRunChangesNoAccount() {
        fake.on("CreateGroup", FakeCognito.error(GroupExistsException.builder(), "x", GroupExistsException.class));
        fake.on("AdminCreateUser", FakeCognito.error(UsernameExistsException.builder(), "x", UsernameExistsException.class));
        fake.on("AdminListGroupsForUser", FakeCognito.groups("acme:employee"));
        var result = run(ORG);
        assertThat(result.exitCode()).isZero();
        assertThat(fake.operations()).doesNotContain("AdminAddUserToGroup", "AdminSetUserPassword");
        assertThat(result.last()).containsEntry("groups_created", 0).containsEntry("admin_created", false);
    }

    @Test
    void aRunThatBrokeOffBeforeTheGroupIsFinished() {
        fake.on("AdminCreateUser", FakeCognito.error(UsernameExistsException.builder(), "x", UsernameExistsException.class));
        fake.on("AdminListGroupsForUser", FakeCognito.groups("globex:admin"));
        assertThat(run(ORG).last()).containsEntry("event", "organisation_ready").containsEntry("admin_created", false);
        assertThat(fake.operations()).contains("AdminAddUserToGroup").doesNotContain("AdminSetUserPassword");
    }

    @Test
    void withoutAnOrganisationItOnlyTurnsTheTrackingOn() {
        var result = run(Map.of("ORG_ADMIN_PASSWORD", PASSWORD)); // on AWS the secret is always there
        assertThat(result.exitCode()).isZero();
        assertThat(fake.operations()).containsExactly("SetUserPoolSessionConfiguration");
        assertThat(result.last()).containsEntry("event", "organisation_refused").containsEntry("reason", "not_configured");
    }

    @ParameterizedTest
    @CsvSource({"ORG_NAME,'',settings_incomplete", "ORG_ADMIN,'',settings_incomplete", "ORG_ADMIN_PASSWORD,'',settings_incomplete",
            "ORG_NAME,ac:me,bad_name", "ORG_NAME,Acme,bad_name", "ORG_ADMIN,olga@acme,bad_admin",
            "ORG_ADMIN_PASSWORD,too short,bad_password", "ORG_ADMIN_PASSWORD,' starts with a space',bad_password"})
    void aBadSettingIsNamedByItsRuleAndMakesNobody(String name, String value, String reason) {
        var result = run(with(name, value));
        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(fake.operations()).containsExactly("SetUserPoolSessionConfiguration");
        assertThat(result.last()).containsEntry("event", "organisation_refused").containsEntry("reason", reason);
        if (!value.isEmpty()) {
            assertThat(result.lines().toString()).doesNotContain(value);
        }
    }

    @Test
    void aPoolOfTheLiteTierGetsNoOrganisation() {
        fake.on("SetUserPoolSessionConfiguration",
                FakeCognito.error(FeatureUnavailableInTierException.builder(), "x", FeatureUnavailableInTierException.class));
        var result = run(ORG);
        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(result.last()).containsEntry("reason", "pool_tier");
        assertThat(fake.operations()).containsExactly("SetUserPoolSessionConfiguration");
    }

    @Test
    void aPasswordThatCognitoItselfRefusesIsNoOutage() {
        fake.on("AdminCreateUser", FakeCognito.error(InvalidPasswordException.builder(), "x", InvalidPasswordException.class));
        var result = run(ORG);
        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(result.last()).containsEntry("event", "organisation_refused").containsEntry("reason", "bad_password");
    }

    @Test
    void withoutCognitoItSaysSoAndCanRunAgain() {
        fake.on("AdminCreateUser", ApiCallTimeoutException.create(2000));
        var result = run(ORG);
        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(result.last()).containsEntry("reason", "idp_unavailable");
    }
}
