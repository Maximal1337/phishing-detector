package phishdet.account;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import phishdet.account.Cognito.NewPasswordRequired;
import phishdet.account.Cognito.Tokens;
import phishdet.account.IdpException.BadPassword;
import phishdet.account.IdpException.IdpBusy;
import phishdet.account.IdpException.IdpUnavailable;
import phishdet.account.IdpException.Refused;
import phishdet.account.IdpException.SessionGone;
import phishdet.account.IdpException.Taken;
import phishdet.account.IdpException.TrackingOff;
import phishdet.log.EventLog;
import phishdet.testing.FakeCognito;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.exception.ApiCallTimeoutException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.*;

/** Cognito's calls, with the errors it can answer and the three budgets, against a fake client. */
@Timeout(30)
class CognitoTest {

    /** Stands in every error's message, as Cognito's own can hold a name and the stand-in's even a token. */
    private static final String CANARY = "olga@acme eyJhbGciOi.canary";

    private final FakeCognito fake = new FakeCognito();
    private final AtomicLong now = new AtomicLong();
    private final Cognito cognito = new Cognito(fake, "pool", "client", Duration.ofSeconds(2), now::get);

    private static AwsServiceException error(AwsServiceException.Builder builder, Class<? extends AwsServiceException> type) {
        return FakeCognito.error(builder, CANARY, type);
    }

    private static AwsServiceException iamRefusal(String code, int status) {
        return CognitoIdentityProviderException.builder().message(CANARY).statusCode(status)
                .awsErrorDetails(AwsErrorDetails.builder().errorCode(code).errorMessage(CANARY).build()).build();
    }

    // --- signing in ---

    @Test
    void theRightPasswordGivesTheTokensWithoutTheIdToken() {
        try (var calls = cognito.forSignIn("r1")) {
            var signedIn = calls.signIn("anna@acme", "a horse and a battery");
            assertThat(signedIn).isEqualTo(new Tokens("access", "refresh")).hasToString("Tokens");
        }
        var request = fake.requests(AdminInitiateAuthRequest.class).getFirst();
        assertThat(request.userPoolId()).isEqualTo("pool");
        assertThat(request.clientId()).isEqualTo("client");
        assertThat(request.authFlow()).isEqualTo(AuthFlowType.ADMIN_USER_PASSWORD_AUTH);
        assertThat(request.authParameters()).isEqualTo(Map.of("USERNAME", "anna@acme", "PASSWORD", "a horse and a battery"));
    }

    @Test
    void aTemporaryPasswordGivesNoTokensBeforeANewOneIsChosen() {
        fake.on("AdminInitiateAuth", AdminInitiateAuthResponse.builder().challengeName(ChallengeNameType.NEW_PASSWORD_REQUIRED)
                .session("the-session").build());
        try (var calls = cognito.forSignIn("r1")) {
            var challenge = calls.signIn("anna@acme", "temporary");
            assertThat(challenge).isInstanceOf(NewPasswordRequired.class).hasToString("NewPasswordRequired");
            assertThat(calls.chooseFirstPassword("anna@acme", (NewPasswordRequired) challenge, "a horse and a battery"))
                    .isEqualTo(new Tokens("access", "refresh"));
        }
        var answer = fake.requests(AdminRespondToAuthChallengeRequest.class).getFirst();
        assertThat(answer.session()).isEqualTo("the-session");
        assertThat(answer.challengeResponses())
                .isEqualTo(Map.of("USERNAME", "anna@acme", "NEW_PASSWORD", "a horse and a battery"));
    }

    @Test
    void anyOtherChallengeMeansThePoolHasChanged() {
        fake.on("AdminInitiateAuth", AdminInitiateAuthResponse.builder().challengeName(ChallengeNameType.SOFTWARE_TOKEN_MFA).build());
        try (var log = EventLog.capture(); var calls = cognito.forSignIn("r1")) {
            assertThatThrownBy(() -> calls.signIn("anna@acme", "pw")).isInstanceOf(IdpUnavailable.class);
            assertThat(log.events("unexpected_challenge")).singleElement()
                    .satisfies(e -> assertThat(e).containsEntry("level", "ERROR").containsEntry("request_id", "r1"));
        }
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "Password attempts exceeded | locked",
            "User is disabled. | disabled",
            "Temporary password has expired and must be reset by an administrator. | temporary_password_expired",
            "Incorrect username or password. | refused",
            "olga@acme eyJhbGciOi.canary | refused"})
    void theReasonComesFromTheExactMessageAndTheMessageGoesNowhere(String message, String reason) {
        fake.on("AdminInitiateAuth", FakeCognito.notAuthorized(message));
        try (var log = EventLog.capture(); var calls = cognito.forSignIn("r1")) {
            var refused = catchThrowableOfType(Refused.class, () -> calls.signIn("olga@acme", "pw"));
            assertThat(refused.reason()).isEqualTo(reason);
            assertThat(refused.getMessage()).isNull();
            assertThat(refused.getCause()).isNull();
            assertThat(log.lines()).as("a wrong password is no event of its own").isEmpty();
        }
    }

    @Test
    void anUnknownNameAndAPasswordToResetAreRefusedLikeAWrongPassword() {
        for (var error : List.of(error(UserNotFoundException.builder(), UserNotFoundException.class),
                error(PasswordResetRequiredException.builder(), PasswordResetRequiredException.class),
                error(UserNotConfirmedException.builder(), UserNotConfirmedException.class))) {
            fake.on("AdminInitiateAuth", error);
            try (var calls = cognito.forSignIn("r1")) {
                assertThat(catchThrowableOfType(Refused.class, () -> calls.signIn("olga@acme", "pw")).reason()).isEqualTo("refused");
            }
            now.addAndGet(Duration.ofSeconds(1).toNanos());
        }
    }

    // --- every other error ---

    @Test
    void throttlingIsBusyAndNeverARefusal() {
        for (var error : List.of(error(TooManyRequestsException.builder(), TooManyRequestsException.class),
                error(LimitExceededException.builder(), LimitExceededException.class), iamRefusal("ThrottlingException", 400))) {
            fake.on("AdminUserGlobalSignOut", error);
            try (var log = EventLog.capture(); var calls = cognito.forSignedIn("r1")) {
                assertThatThrownBy(() -> calls.signOutEverywhere("anna@acme")).isInstanceOf(IdpBusy.class);
                assertThat(log.events("idp_busy")).singleElement().satisfies(e -> assertThat(e).containsEntry("level", "WARN")
                        .containsEntry("operation", "AdminUserGlobalSignOut").containsEntry("request_id", "r1"));
                assertThat(log.lines().toString()).doesNotContain("olga").doesNotContain("eyJ");
            }
        }
    }

    @Test
    void anythingUnexpectedIsUnavailableAndLogsTheClassNameOnly() {
        // The SDK throws the last one when its wait for credentials is interrupted. The four before it are a refusal only
        // where somebody's password or refresh token is checked, and this call checks none.
        for (var error : List.of(error(InternalErrorException.builder(), InternalErrorException.class),
                error(ResourceNotFoundException.builder(), ResourceNotFoundException.class),
                error(InvalidParameterException.builder(), InvalidParameterException.class),
                iamRefusal("AccessDeniedException", 403), ApiCallTimeoutException.create(2000), FakeCognito.notAuthorized(CANARY),
                error(UserNotFoundException.builder(), UserNotFoundException.class),
                error(PasswordResetRequiredException.builder(), PasswordResetRequiredException.class),
                error(UserNotConfirmedException.builder(), UserNotConfirmedException.class), new IllegalStateException(CANARY))) {
            fake.on("AdminDisableUser", error);
            try (var log = EventLog.capture(); var calls = cognito.forAdmin("r1")) {
                assertThatThrownBy(() -> calls.disable("olga@acme")).isInstanceOf(IdpUnavailable.class).hasMessage(null).hasNoCause();
                assertThat(log.lines()).singleElement().satisfies(e -> {
                    assertThat(e).containsEntry("event", "idp_unavailable").containsEntry("level", "ERROR")
                            .containsEntry("operation", "AdminDisableUser")
                            .containsEntry("error", error.getClass().getSimpleName()).containsEntry("request_id", "r1");
                    assertThat(e.toString()).doesNotContain("olga").doesNotContain("eyJ");
                });
            }
        }
    }

    @Test
    void aNameInUseAndABadPasswordHaveTheirOwnAnswers() {
        fake.on("AdminCreateUser", error(UsernameExistsException.builder(), UsernameExistsException.class));
        fake.on("AdminSetUserPassword", error(InvalidPasswordException.builder(), InvalidPasswordException.class));
        try (var calls = cognito.forAdmin("r1")) {
            assertThatThrownBy(() -> calls.createUser("ben@acme", "temporary")).isInstanceOf(Taken.class);
            assertThatThrownBy(() -> calls.setPassword("ben@acme", "pw", true)).isInstanceOf(BadPassword.class);
        }
    }

    // --- ending one session ---

    @Test
    void aSessionThatIsGoneIsToldApartFromEveryRefusal() {
        for (var gone : List.of(error(ResourceNotFoundException.builder(), ResourceNotFoundException.class),
                error(UserNotFoundException.builder(), UserNotFoundException.class))) {
            fake.on("AdminRevokeUserSession", gone);
            try (var calls = cognito.forSignedIn("r1")) {
                assertThatThrownBy(() -> calls.revokeSession("anna@acme", "tkn1")).isInstanceOf(SessionGone.class);
            }
        }
        for (var refusal : List.of(FakeCognito.notAuthorized(CANARY), iamRefusal("AccessDeniedException", 403),
                iamRefusal("NotAuthorized", 401), iamRefusal("ResourceNotFoundException", 400))) {
            fake.on("AdminRevokeUserSession", refusal);
            try (var calls = cognito.forSignedIn("r1")) {
                assertThatThrownBy(() -> calls.revokeSession("anna@acme", "tkn1")).isInstanceOf(IdpUnavailable.class);
            }
        }
    }

    @Test
    void aPoolThatTracksNoSessionsIsAnEventOfItsOwn() {
        fake.on("AdminRevokeUserSession", error(OperationNotEnabledException.builder(), OperationNotEnabledException.class));
        try (var log = EventLog.capture(); var calls = cognito.forSignedIn("r1")) {
            assertThatThrownBy(() -> calls.revokeSession("anna@acme", "tkn1")).isInstanceOf(TrackingOff.class);
            assertThat(log.events("session_tracking_off")).singleElement().satisfies(e -> assertThat(e)
                    .containsEntry("level", "ERROR").containsEntry("operation", "AdminRevokeUserSession"));
            assertThat(log.lines().toString()).doesNotContain("tkn1").doesNotContain("olga").doesNotContain("eyJ");
        }
    }

    // --- lists ---

    @Test
    void aListAsksForAtMostSixtyPeopleAndReadsOnlyWhatItNeeds() {
        fake.on("ListUsersInGroup", ListUsersInGroupResponse.builder().nextToken("more").users(
                UserType.builder().username("anna@acme").enabled(true).userStatus(UserStatusType.CONFIRMED)
                        .attributes(FakeCognito.sub("sub-1")).build(),
                UserType.builder().username("ben@acme").enabled(false).userStatus(UserStatusType.FORCE_CHANGE_PASSWORD)
                        .attributes(FakeCognito.sub("sub-2")).build()).build());
        try (var calls = cognito.forAdmin("r1")) {
            var page = calls.members("acme:admin", null);
            assertThat(page.next()).isEqualTo("more");
            assertThat(page.members()).containsExactly(new Cognito.Member("sub-1", "anna@acme", true, false),
                    new Cognito.Member("sub-2", "ben@acme", false, true));
            calls.members("acme:admin", "more");
            calls.groupsOf("anna@acme");
        }
        assertThat(fake.requests(ListUsersInGroupRequest.class)).allSatisfy(r -> assertThat(r.limit()).isBetween(1, 60));
        assertThat(fake.requests(AdminListGroupsForUserRequest.class)).allSatisfy(r -> assertThat(r.limit()).isBetween(1, 60));
        assertThat(fake.requests(ListUsersInGroupRequest.class).get(1).nextToken()).isEqualTo("more");
    }

    // --- the budgets ---

    @Test
    void aThirdSignInAtOnceIsBusyWithoutWaiting() {
        try (var first = cognito.forSignIn("r1"); var second = cognito.forSignIn("r2")) {
            assertThat(first).isNotSameAs(second);
            long started = System.nanoTime();
            assertThatThrownBy(() -> cognito.forSignIn("r3")).isInstanceOf(IdpBusy.class);
            assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofMillis(500));
        }
        try (var again = cognito.forSignIn("r4")) {
            assertThat(again).as("a closed one gives its place back").isNotNull();
        }
    }

    @Test
    void theSixthSignInWithinASecondIsBusy() {
        for (int i = 0; i < 5; i++) {
            cognito.forSignIn("r").close();
            now.addAndGet(Duration.ofMillis(100).toNanos());
        }
        assertThatThrownBy(() -> cognito.forSignIn("r")).isInstanceOf(IdpBusy.class);
        now.set(Duration.ofMillis(999).toNanos());
        assertThatThrownBy(() -> cognito.forSignIn("r")).isInstanceOf(IdpBusy.class);
        now.set(Duration.ofMillis(1000).toNanos());
        cognito.forSignIn("r").close(); // the first start is a second old
        assertThatThrownBy(() -> cognito.forSignIn("r")).as("the second one isn't").isInstanceOf(IdpBusy.class);
    }

    @Test
    void oneBudgetNeverUsesUpAnother() {
        try (var s1 = cognito.forSignIn("s1"); var s2 = cognito.forSignIn("s2");
                var a1 = cognito.forAdmin("a1"); var a2 = cognito.forAdmin("a2")) {
            assertThat(List.of(s1, s2, a1, a2)).doesNotHaveDuplicates();
            assertThatThrownBy(() -> cognito.forAdmin("a3")).isInstanceOf(IdpBusy.class);
            try (var refresh = cognito.forSignedIn("r1")) {
                assertThat(refresh.refresh("refresh")).isEqualTo(new Tokens("access", null));
            }
        }
    }

    @Test
    void ofEightRefreshesAtOnceFourReachCognito() throws Exception {
        var held = new CountDownLatch(1);
        var inside = new CountDownLatch(4);
        fake.on("AdminInitiateAuth", request -> {
            inside.countDown();
            try {
                held.await();
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
            }
            return FakeCognito.tokens("access", null);
        });
        var busy = new AtomicInteger();
        var refused = new CountDownLatch(4);
        List<Future<?>> requests = new ArrayList<>();
        try (var threads = Executors.newFixedThreadPool(8)) {
            for (int i = 0; i < 8; i++) {
                requests.add(threads.submit(() -> {
                    try (var calls = cognito.forSignedIn("r")) {
                        calls.refresh("refresh");
                    } catch (IdpBusy full) {
                        busy.incrementAndGet();
                        refused.countDown();
                    }
                }));
            }
            assertThat(inside.await(10, TimeUnit.SECONDS)).isTrue();
            assertThat(refused.await(10, TimeUnit.SECONDS)).as("the others are refused while the four still wait").isTrue();
            held.countDown();
            for (var request : requests) {
                request.get(10, TimeUnit.SECONDS);
            }
        }
        assertThat(busy).hasValue(4);
        assertThat(fake.operations()).hasSize(4);
    }

    @Test
    void aPlaceIsGivenBackAfterAFailureAndOnlyOnce() {
        fake.on("AdminInitiateAuth", FakeCognito.notAuthorized("x"));
        for (int i = 0; i < 10; i++) {
            var calls = cognito.forSignedIn("r");
            assertThatThrownBy(() -> calls.refresh("refresh")).isInstanceOf(Refused.class);
            calls.close();
            calls.close(); // gives nothing back
        }
        var open = new ArrayList<Cognito.Calls>();
        for (int i = 0; i < 4; i++) {
            open.add(cognito.forSignedIn("r"));
        }
        assertThatThrownBy(() -> cognito.forSignedIn("r")).isInstanceOf(IdpBusy.class);
        open.forEach(Cognito.Calls::close);
    }

    // --- 2 seconds at most ---

    /** A call that never ends by itself, as when the answer comes a byte at a time; {@code release} ends it at last. */
    private void neverEnds(CountDownLatch interrupted, CountDownLatch release) {
        fake.on("AdminInitiateAuth", request -> {
            boolean ended = false;
            while (!ended) {
                try {
                    ended = release.await(20, TimeUnit.SECONDS);
                } catch (InterruptedException stopped) {
                    interrupted.countDown();
                }
            }
            return FakeCognito.tokens("access", null);
        });
    }

    @Test
    void nobodyWaitsLongerThanTwoSecondsAndThePlaceComesBackOnceWhenTheCallHasEnded() throws Exception {
        var interrupted = new CountDownLatch(2);
        var release = new CountDownLatch(1);
        neverEnds(interrupted, release);
        try (var log = EventLog.capture(); var callers = Executors.newFixedThreadPool(2)) {
            var answers = new ArrayList<Future<?>>();
            for (var id : List.of("r1", "r2")) {
                var calls = cognito.forSignIn(id);
                answers.add(callers.submit(() -> {
                    long start = System.nanoTime();
                    try (calls) {
                        assertThatThrownBy(() -> calls.signIn("anna@acme", "pw")).isInstanceOf(IdpUnavailable.class);
                    }
                    calls.close(); // once more: that gives nothing back either
                    assertThat(Duration.ofNanos(System.nanoTime() - start)).isBetween(Duration.ofMillis(1_900), Duration.ofMillis(2_500));
                }));
            }
            for (var answer : answers) {
                answer.get(10, TimeUnit.SECONDS);
            }
            assertThat(log.lines()).hasSize(2).allSatisfy(line -> assertThat(line).containsEntry("event", "idp_unavailable")
                    .containsEntry("operation", "AdminInitiateAuth").containsEntry("error", "TimeoutException"));
            assertThat(log.lines()).extracting(line -> line.get("request_id")).containsExactlyInAnyOrder("r1", "r2");
        }
        assertThat(interrupted.await(5, TimeUnit.SECONDS)).as("both calls were told to stop").isTrue();
        now.addAndGet(Duration.ofSeconds(1).toNanos());
        assertThatThrownBy(() -> cognito.forSignIn("r3")).as("they still run, so they still hold both places").isInstanceOf(IdpBusy.class);

        release.countDown();
        var open = new ArrayList<Cognito.Calls>();
        await(() -> open.add(cognito.forSignIn("r4")));
        await(() -> open.add(cognito.forSignIn("r5")));
        assertThatThrownBy(() -> cognito.forSignIn("r6")).as("two places, no more").isInstanceOf(IdpBusy.class);
        open.forEach(Cognito.Calls::close);
    }

    /** Tries again while there is no place: a call that has been released ends on its own thread. */
    private static void await(Runnable open) throws InterruptedException {
        for (int i = 0; i < 100; i++) {
            try {
                open.run();
                return;
            } catch (IdpBusy notYet) {
                Thread.sleep(50);
            }
        }
        throw new AssertionError("no place came back within 5 s");
    }

    @Test
    void aCallerWhoIsStoppedStopsTheCallAndStaysInterrupted() throws Exception {
        var interrupted = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        neverEnds(interrupted, release);
        try (var log = EventLog.capture(); var calls = cognito.forSignIn("r1")) {
            Thread.currentThread().interrupt();
            assertThatThrownBy(() -> calls.signIn("anna@acme", "pw")).isInstanceOf(IdpUnavailable.class);
            assertThat(Thread.interrupted()).as("the flag is kept").isTrue();
            assertThat(log.events("idp_unavailable")).singleElement()
                    .satisfies(e -> assertThat(e).containsEntry("error", "InterruptedException").containsEntry("request_id", "r1"));
        }
        assertThat(interrupted.await(5, TimeUnit.SECONDS)).isTrue();
        release.countDown();
    }

    @Test
    void aCallWhoseThreadCannotStartHasEndedToo() {
        var ended = new AtomicInteger();
        assertThatThrownBy(() -> Deadline.call(task -> new Thread(task) {
            @Override
            public void start() {
                throw new OutOfMemoryError("no thread");
            }
        }, Duration.ofSeconds(2), () -> "never", ended::incrementAndGet)).isInstanceOf(OutOfMemoryError.class);
        assertThat(ended).hasValue(1);
    }

    @Test
    void aClosedRequestMakesNoCall() {
        var calls = cognito.forSignIn("r1");
        calls.close();
        assertThatThrownBy(() -> calls.signIn("anna@acme", "pw")).isInstanceOf(IllegalStateException.class);
        assertThat(fake.operations()).isEmpty();
    }

    // --- only the operations the task roles allow ---

    /** Every method once: the fake has only the allowed operations and throws on any other. */
    @Test
    void everyMethodUsesOnlyTheAllowedOperations() {
        try (var calls = cognito.forJob()) {
            calls.signIn("anna@acme", "pw");
            calls.chooseFirstPassword("anna@acme", new NewPasswordRequired("s"), "pw");
            calls.refresh("refresh");
            calls.revokeSession("anna@acme", "tkn1");
            calls.signOutEverywhere("anna@acme");
            calls.setPassword("anna@acme", "pw", false);
            assertThat(calls.createUser("anna@acme", "pw")).isEqualTo("a-new-sub");
            calls.disable("anna@acme");
            calls.enable("anna@acme");
            calls.addToGroup("anna@acme", "acme:admin");
            calls.removeFromGroup("anna@acme", "acme:admin");
            calls.groupsOf("anna@acme");
            calls.members("acme:admin", null);
            calls.turnOnSessionTracking();
            assertThat(calls.createGroup("acme:admin")).isTrue();
        }
        assertThat(fake.requests(AdminInitiateAuthRequest.class)).extracting(AdminInitiateAuthRequest::authFlow)
                .containsExactly(AuthFlowType.ADMIN_USER_PASSWORD_AUTH, AuthFlowType.REFRESH_TOKEN_AUTH);
        assertThat(fake.requests(AdminCreateUserRequest.class).getFirst().messageAction())
                .as("Cognito sends nobody a message").isEqualTo(MessageActionType.SUPPRESS);
    }
}
