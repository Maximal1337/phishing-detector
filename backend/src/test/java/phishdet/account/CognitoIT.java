package phishdet.account;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import phishdet.account.Cognito.NewPasswordRequired;
import phishdet.account.Cognito.Tokens;
import phishdet.account.IdpException.PoolTier;
import phishdet.account.IdpException.Refused;
import phishdet.account.IdpException.SessionGone;
import phishdet.account.IdpException.Taken;
import phishdet.account.IdpException.TrackingOff;
import phishdet.account.TokenVerifier.Refusal;
import phishdet.account.TokenVerifier.SignedIn;
import phishdet.config.CognitoConfig;
import phishdet.config.Env;
import phishdet.log.EventLog;
import software.amazon.awssdk.services.cognitoidentityprovider.CognitoIdentityProviderClient;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ExplicitAuthFlowsType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserPoolTierType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserSessionTrackingType;

/**
 * Every call of Cognito and the first-admin job against compose's stand-in, through the client the API uses. Each test
 * makes its own user pool with session tracking off, as a new pool on AWS has it; people get names made at run time.
 */
@Tag("integration")
@Timeout(120)
class CognitoIT {

    private static final Env ENV = Env.system(); // compose.test.yml, x-cognito
    private static final CognitoIdentityProviderClient CLIENT = CognitoConfig.client(ENV, Duration.ofSeconds(10));

    @AfterAll
    static void close() {
        CLIENT.close();
    }

    /** A new pool with an app client, and what the API needs for it. */
    private record Pool(String id, String client) {

        static Pool create(UserPoolTierType tier) {
            var id = CLIENT.createUserPool(r -> r.poolName("test-" + UUID.randomUUID()).userPoolTier(tier)
                    .policies(p -> p.passwordPolicy(rule -> rule.minimumLength(15).requireLowercase(false) // as standin/start.py
                            .requireUppercase(false).requireNumbers(false).requireSymbols(false)))).userPool().id();
            var client = CLIENT.createUserPoolClient(r -> r.userPoolId(id).clientName("test").explicitAuthFlows(
                    ExplicitAuthFlowsType.ALLOW_ADMIN_USER_PASSWORD_AUTH, ExplicitAuthFlowsType.ALLOW_REFRESH_TOKEN_AUTH));
            return new Pool(id, client.userPoolClient().clientId());
        }

        Cognito cognito() {
            return new Cognito(CLIENT, id, client, Duration.ofSeconds(10));
        }

        TokenVerifier verifier() {
            return new TokenVerifier(new CognitoKeys(ENV.get("COGNITO_ENDPOINT", "") + "/" + id + "/.well-known/jwks.json"),
                    "https://cognito-idp.eu-north-1.amazonaws.com/" + id, client, Duration.ofSeconds(300), Clock.systemUTC());
        }

        SignedIn check(Tokens tokens) throws KeysUnavailable {
            return (SignedIn) verifier().check(tokens.access());
        }

        /** Runs the first-admin job on this pool and returns its exit code. */
        int firstAdmin(Map<String, String> settings, EventLog.Capture log) {
            var job = new FirstAdmin(new Env(settings), cognito());
            job.run(null);
            assertThat(log.lines().toString()).doesNotContain(settings.getOrDefault("ORG_ADMIN_PASSWORD", "no password"));
            return job.getExitCode();
        }
    }

    private static String newLogin() {
        return "z" + UUID.randomUUID().toString().substring(0, 8);
    }

    private static Tokens signIn(Cognito.Calls calls, String name, String password) {
        return (Tokens) calls.signIn(name, password);
    }

    @Test
    void aPersonFromTheFirstPasswordToTheDisable() throws Exception {
        var pool = Pool.create(UserPoolTierType.ESSENTIALS);
        var anna = newLogin() + "@acme";
        var first = Passwords.temporary();
        var own = Passwords.temporary();
        try (var calls = pool.cognito().forJob()) {
            calls.turnOnSessionTracking();
            assertThat(calls.createGroup("acme:analyst")).isTrue();
            assertThat(calls.createGroup("acme:analyst")).as("exists").isFalse();
            assertThat(calls.createGroup("acme:employee")).isTrue();
            var sub = calls.createUser(anna, first);
            assertThatThrownBy(() -> calls.createUser(anna, first)).isInstanceOf(Taken.class);
            assertThat(calls.groupsOf(anna)).isEmpty();
            calls.addToGroup(anna, "acme:analyst");
            assertThat(calls.groupsOf(anna)).containsExactly("acme:analyst");
            assertThat(calls.members("acme:analyst", null)).isEqualTo(
                    new Cognito.Page(List.of(new Cognito.Member(sub, anna, true, true)), null));

            // the first password gives no tokens until it is replaced
            var challenge = calls.signIn(anna, first);
            assertThat(challenge).isInstanceOf(NewPasswordRequired.class);
            var tokens = calls.chooseFirstPassword(anna, (NewPasswordRequired) challenge, own);
            assertThat(pool.check(tokens).account()).isEqualTo(new Account(sub, "acme", anna.split("@")[0], Role.ANALYST));
            assertThat(catchThrowableOfType(Refused.class, () -> calls.signIn(anna, first)).reason()).isEqualTo("refused");
            assertThat(calls.members("acme:analyst", null).members().getFirst().mustChangePassword()).isFalse();

            // a refresh keeps the person and the session
            var refreshed = calls.refresh(tokens.refresh());
            assertThat(refreshed.refresh()).isNull();
            assertThat(pool.check(refreshed).sid()).isEqualTo(pool.check(tokens).sid());

            // another role, then none of the old one
            calls.addToGroup(anna, "acme:employee");
            assertThat(pool.verifier().check(calls.refresh(tokens.refresh()).access())).as("two roles").isEqualTo(Refusal.NO_ROLE);
            calls.removeFromGroup(anna, "acme:analyst");
            assertThat(pool.check(signIn(calls, anna, own)).account().role()).isEqualTo(Role.EMPLOYEE);

            // a new password from an admin is temporary again
            calls.setPassword(anna, first, false);
            assertThat(calls.signIn(anna, first)).isInstanceOf(NewPasswordRequired.class);
            calls.setPassword(anna, own, true);
            var last = signIn(calls, anna, own);

            calls.signOutEverywhere(anna);
            assertThatThrownBy(() -> calls.refresh(last.refresh())).isInstanceOf(Refused.class);
            calls.disable(anna);
            assertThat(catchThrowableOfType(Refused.class, () -> calls.signIn(anna, own)).reason()).isEqualTo("disabled");
            assertThat(calls.members("acme:employee", null).members().getFirst().enabled()).isFalse();
            calls.enable(anna);
            assertThatThrownBy(() -> calls.refresh(last.refresh())).as("old tokens stay dead").isInstanceOf(Refused.class);
            assertThat(calls.signIn(anna, own)).isInstanceOf(Tokens.class);
        }
    }

    @Test
    void anUnknownNameIsRefusedLikeAWrongPassword() {
        try (var calls = Pool.create(UserPoolTierType.ESSENTIALS).cognito().forSignIn("r1")) {
            assertThat(catchThrowableOfType(Refused.class, () -> calls.signIn(newLogin() + "@acme", "pw")).reason()).isEqualTo("refused");
        }
    }

    @Test
    void aSignOutEndsOneSessionAndNoOther() throws Exception {
        var pool = Pool.create(UserPoolTierType.ESSENTIALS);
        var anna = newLogin() + "@acme";
        var ben = newLogin() + "@acme";
        var password = Passwords.temporary();
        try (var calls = pool.cognito().forJob()) {
            calls.turnOnSessionTracking();
            calls.createGroup("acme:employee");
            for (var name : List.of(anna, ben)) {
                calls.createUser(name, Passwords.temporary());
                calls.setPassword(name, password, true);
                calls.addToGroup(name, "acme:employee");
            }
            var one = signIn(calls, anna, password);
            var two = signIn(calls, anna, password);
            var sid = pool.check(one).sid();
            assertThat(pool.check(two).sid()).isNotEqualTo(sid);
            assertThatThrownBy(() -> calls.revokeSession(ben, sid)).as("not ben's").isInstanceOf(SessionGone.class);
            calls.revokeSession(anna, sid);
            assertThatThrownBy(() -> calls.refresh(one.refresh())).isInstanceOf(Refused.class);
            assertThat(calls.refresh(two.refresh())).as("the other browser").isInstanceOf(Tokens.class);
            assertThatThrownBy(() -> calls.revokeSession(anna, sid)).as("again").isInstanceOf(SessionGone.class);
            assertThatThrownBy(() -> calls.revokeSession(newLogin() + "@acme", sid)).isInstanceOf(SessionGone.class);
        }
    }

    // --- the first-admin job ---

    private static Map<String, String> settings(String admin, String password) {
        return Map.of("ORG_NAME", "acme", "ORG_ADMIN", admin, "ORG_ADMIN_PASSWORD", password);
    }

    @Test
    void theJobTurnsTrackingOnAndMakesAnAdminWhoseOwnPasswordItNeverTouches() throws Exception {
        var pool = Pool.create(UserPoolTierType.ESSENTIALS);
        var admin = newLogin();
        var first = Passwords.temporary();
        var own = Passwords.temporary();
        assertThat(CLIENT.getUserPoolSessionConfiguration(r -> r.userPoolId(pool.id())).userSessionTracking())
                .as("off in a new pool").isEqualTo(UserSessionTrackingType.DISABLED);
        try (var log = EventLog.capture(); var calls = pool.cognito().forJob()) {
            assertThatThrownBy(() -> calls.revokeSession(admin + "@acme", "tkn" + "0".repeat(25))).isInstanceOf(TrackingOff.class);

            assertThat(pool.firstAdmin(settings(admin, first), log)).isZero();
            var tracking = CLIENT.getUserPoolSessionConfiguration(r -> r.userPoolId(pool.id())); // not through Cognito
            assertThat(tracking.userSessionTracking()).isEqualTo(UserSessionTrackingType.ENABLED);
            assertThat(tracking.tokenSession().maxPerUser()).isEqualTo(20);
            assertThat(log.events("organisation_ready").getLast()).containsEntry("groups_created", 3).containsEntry("admin_created", true);

            var tokens = calls.chooseFirstPassword(admin + "@acme", (NewPasswordRequired) calls.signIn(admin + "@acme", first), own);
            assertThat(pool.check(tokens).account().role()).isEqualTo(Role.ADMIN);
            assertThat(pool.check(tokens).sid()).matches("tkn[a-z0-9]{25}");

            assertThat(pool.firstAdmin(settings(admin, first), log)).as("again").isZero();
            assertThat(log.events("organisation_ready").getLast()).containsEntry("groups_created", 0).containsEntry("admin_created", false);
            assertThat(calls.signIn(admin + "@acme", own)).as("the admin's own password still works").isInstanceOf(Tokens.class);
            assertThat(calls.refresh(tokens.refresh())).as("and so does the session").isInstanceOf(Tokens.class);
        }
    }

    @Test
    void theJobFinishesARunThatBrokeOff() {
        var pool = Pool.create(UserPoolTierType.ESSENTIALS);
        var admin = newLogin();
        try (var log = EventLog.capture(); var calls = pool.cognito().forJob()) {
            calls.createUser(admin + "@acme", Passwords.temporary()); // made, but in no group yet
            assertThat(pool.firstAdmin(settings(admin, Passwords.temporary()), log)).isZero();
            assertThat(calls.groupsOf(admin + "@acme")).containsExactly("acme:admin");
        }
    }

    @Test
    void theJobWithoutAnOrganisationOrWithABadOne() {
        var pool = Pool.create(UserPoolTierType.ESSENTIALS);
        try (var log = EventLog.capture()) {
            assertThat(pool.firstAdmin(Map.of(), log)).isZero();
            assertThat(CLIENT.getUserPoolSessionConfiguration(r -> r.userPoolId(pool.id())).userSessionTracking())
                    .isEqualTo(UserSessionTrackingType.ENABLED);
            assertThat(pool.firstAdmin(settings("Not A Name", Passwords.temporary()), log)).isEqualTo(1);
            var weak = new HashMap<>(settings(newLogin(), "weak-zq"));
            assertThat(pool.firstAdmin(weak, log)).isEqualTo(1);
            assertThat(log.events("organisation_refused")).extracting(e -> e.get("reason"))
                    .containsExactly("not_configured", "bad_admin", "bad_password");
        }
        assertThat(CLIENT.listGroups(r -> r.userPoolId(pool.id())).groups()).isEmpty();
    }

    @Test
    void aLitePoolCannotTrackSessions() {
        var pool = Pool.create(UserPoolTierType.LITE);
        try (var log = EventLog.capture(); var calls = pool.cognito().forJob()) {
            assertThatThrownBy(calls::turnOnSessionTracking).isInstanceOf(PoolTier.class);
            assertThat(pool.firstAdmin(settings(newLogin(), Passwords.temporary()), log)).isEqualTo(1);
            assertThat(log.events("organisation_refused").getLast()).containsEntry("reason", "pool_tier");
        }
        assertThat(CLIENT.listGroups(r -> r.userPoolId(pool.id())).groups()).isEmpty();
    }
}
