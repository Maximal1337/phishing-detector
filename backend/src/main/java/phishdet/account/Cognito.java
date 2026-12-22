package phishdet.account;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;
import java.util.function.LongSupplier;

import phishdet.account.IdpException.BadPassword;
import phishdet.account.IdpException.IdpBusy;
import phishdet.account.IdpException.IdpUnavailable;
import phishdet.account.IdpException.PoolTier;
import phishdet.account.IdpException.Refused;
import phishdet.account.IdpException.SessionGone;
import phishdet.account.IdpException.Taken;
import phishdet.account.IdpException.TrackingOff;
import phishdet.log.EventLog;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.services.cognitoidentityprovider.CognitoIdentityProviderClient;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AttributeType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AuthFlowType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AuthenticationResultType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ChallengeNameType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.FeatureUnavailableInTierException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.GroupExistsException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.GroupType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.InvalidPasswordException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.LimitExceededException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.MessageActionType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.NotAuthorizedException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.OperationNotEnabledException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.PasswordResetRequiredException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ResourceNotFoundException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.TooManyRequestsException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserNotConfirmedException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserNotFoundException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserSessionTrackingType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserStatusType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UsernameExistsException;

/**
 * Amazon Cognito, which holds the people, their passwords, roles and sessions. The only class that calls it: every call
 * is an IAM-signed one on the one user pool, and every error becomes one of {@link IdpException}'s answers here.
 *
 * <p>A call needs a {@link Calls}, which one HTTP request opens and closes (try-with-resources) and which holds that
 * request's place in one of three budgets. So calls can't go past a budget, a flood of sign-ins can't keep the people
 * who are signed in from working, and at most 8 of Tomcat's 16 threads wait for Cognito.
 */
public final class Cognito {

    /** The most sessions one person can have; a further sign-in ends the one used least recently. */
    public static final int MAX_SESSIONS = 20;
    static final int PAGE = 60; // the most people Cognito lists in one answer
    private static final String SIGN_IN = "AdminInitiateAuth"; // a refresh too
    private static final String FIRST_PASSWORD = "AdminRespondToAuthChallenge";
    private static final String REVOKE = "AdminRevokeUserSession";

    private final CognitoIdentityProviderClient client;
    private final String poolId;
    private final String clientId;
    private final Duration limit;
    private final Budget signIns;
    private final Budget signedIn;
    private final Budget admins;

    /** {@code limit}: how long one call may take. */
    public Cognito(CognitoIdentityProviderClient client, String poolId, String clientId, Duration limit) {
        this(client, poolId, clientId, limit, System::nanoTime);
    }

    Cognito(CognitoIdentityProviderClient client, String poolId, String clientId, Duration limit, LongSupplier nanoTime) {
        this.client = client;
        this.poolId = poolId;
        this.clientId = clientId;
        this.limit = limit;
        signIns = new Budget(2, 5, nanoTime);
        signedIn = new Budget(4, Integer.MAX_VALUE, nanoTime);
        admins = new Budget(2, Integer.MAX_VALUE, nanoTime);
    }

    /** For a sign-in: 2 at once, 5 starts a second. Throws {@link IdpBusy} when there is no place. */
    public Calls forSignIn(String requestId) {
        return open(signIns, requestId);
    }

    /** For a refresh, a sign-out or a change of the own password: 4 at once. */
    public Calls forSignedIn(String requestId) {
        return open(signedIn, requestId);
    }

    /** For an admin's action on the accounts, all of its calls together: 2 at once. */
    public Calls forAdmin(String requestId) {
        return open(admins, requestId);
    }

    /** For the first-admin job, which serves no requests. */
    Calls forJob() {
        return new Calls(null, null);
    }

    private Calls open(Budget budget, String requestId) {
        if (!budget.tryTake()) {
            throw new IdpBusy();
        }
        return new Calls(budget, requestId);
    }

    /** What a sign-in with the right password gives. */
    public sealed interface SignIn {
    }

    /** The person has a temporary password: Cognito gives no tokens until {@code session} is answered with a new one. */
    public record NewPasswordRequired(String session) implements SignIn {
        @Override
        public String toString() {
            return "NewPasswordRequired"; // never the session
        }
    }

    /** The access and the refresh token; {@code refresh} is null after a refresh. The ID token is dropped here. */
    public record Tokens(String access, String refresh) implements SignIn {
        @Override
        public String toString() {
            return "Tokens"; // never a token
        }
    }

    /** A person as a group's list shows them. */
    public record Member(String sub, String username, boolean enabled, boolean mustChangePassword) {
    }

    /** One page of a group's members; {@code next} is null on the last one. */
    public record Page(List<Member> members, String next) {
    }

    /**
     * The calls of one HTTP request, or of the first-admin job. The budget's place is given back once: when this is
     * closed and no call is running any more, also one the request has stopped waiting for.
     */
    public final class Calls implements AutoCloseable {

        private final Budget budget;
        private final String requestId;
        private int holders = 1; // of the place: this, until it is closed, and every running call
        private boolean closed;

        private Calls(Budget budget, String requestId) {
            this.budget = budget;
            this.requestId = requestId;
        }

        @Override
        public synchronized void close() {
            if (!closed) {
                closed = true;
                release();
            }
        }

        private synchronized void hold() {
            if (closed) {
                throw new IllegalStateException("a call after the request has ended");
            }
            holders++;
        }

        private synchronized void release() {
            holders--;
            if (holders == 0 && budget != null) {
                budget.giveBack();
            }
        }

        // --- signing in and out ---

        public SignIn signIn(String username, String password) {
            var answer = call(SIGN_IN, () -> client.adminInitiateAuth(r -> r.userPoolId(poolId).clientId(clientId)
                    .authFlow(AuthFlowType.ADMIN_USER_PASSWORD_AUTH)
                    .authParameters(Map.of("USERNAME", username, "PASSWORD", Passwords.normalised(password)))));
            return answer.challengeName() == ChallengeNameType.NEW_PASSWORD_REQUIRED
                    ? new NewPasswordRequired(answer.session())
                    : tokens(answer.authenticationResult(), answer.challengeNameAsString());
        }

        /** Answers {@link NewPasswordRequired}, in the name that just passed the password check. */
        public Tokens chooseFirstPassword(String username, NewPasswordRequired challenge, String password) {
            var answer = call(FIRST_PASSWORD, () -> client.adminRespondToAuthChallenge(r -> r.userPoolId(poolId)
                    .clientId(clientId).challengeName(ChallengeNameType.NEW_PASSWORD_REQUIRED).session(challenge.session())
                    .challengeResponses(Map.of("USERNAME", username, "NEW_PASSWORD", Passwords.normalised(password)))));
            return tokens(answer.authenticationResult(), answer.challengeNameAsString());
        }

        public Tokens refresh(String refreshToken) {
            var answer = call(SIGN_IN, () -> client.adminInitiateAuth(r -> r.userPoolId(poolId).clientId(clientId)
                    .authFlow(AuthFlowType.REFRESH_TOKEN_AUTH).authParameters(Map.of("REFRESH_TOKEN", refreshToken))));
            return tokens(answer.authenticationResult(), answer.challengeNameAsString());
        }

        /** Ends one session; {@link SessionGone} when it had already ended. */
        public void revokeSession(String username, String sid) {
            call(REVOKE, () -> client.adminRevokeUserSession(r -> r.userPoolId(poolId).username(username).sessionId(sid)));
        }

        /** Ends every session of the person. */
        public void signOutEverywhere(String username) {
            call("AdminUserGlobalSignOut", () -> client.adminUserGlobalSignOut(r -> r.userPoolId(poolId).username(username)));
        }

        /** Sets the person's own password, or a temporary one that must be replaced at the next sign-in. */
        public void setPassword(String username, String password, boolean permanent) {
            call("AdminSetUserPassword", () -> client.adminSetUserPassword(r -> r.userPoolId(poolId).username(username)
                    .password(Passwords.normalised(password)).permanent(permanent)));
        }

        // --- people and roles ---

        /** Makes a person with a temporary password and returns their id. Cognito sends no message. */
        public String createUser(String username, String temporaryPassword) {
            return call("AdminCreateUser", () -> client.adminCreateUser(r -> r.userPoolId(poolId).username(username)
                    .temporaryPassword(Passwords.normalised(temporaryPassword)).messageAction(MessageActionType.SUPPRESS)))
                    .user().attributes().stream().filter(a -> "sub".equals(a.name())).map(AttributeType::value)
                    .findFirst().orElse(null);
        }

        public void disable(String username) {
            call("AdminDisableUser", () -> client.adminDisableUser(r -> r.userPoolId(poolId).username(username)));
        }

        public void enable(String username) {
            call("AdminEnableUser", () -> client.adminEnableUser(r -> r.userPoolId(poolId).username(username)));
        }

        public void addToGroup(String username, String group) {
            call("AdminAddUserToGroup", () -> client.adminAddUserToGroup(r -> r.userPoolId(poolId).username(username)
                    .groupName(group)));
        }

        public void removeFromGroup(String username, String group) {
            call("AdminRemoveUserFromGroup", () -> client.adminRemoveUserFromGroup(r -> r.userPoolId(poolId)
                    .username(username).groupName(group)));
        }

        /** The names of the person's groups: at most the first page, 60, far more than one person has. */
        public List<String> groupsOf(String username) {
            return call("AdminListGroupsForUser", () -> client.adminListGroupsForUser(r -> r.userPoolId(poolId)
                    .username(username).limit(PAGE))).groups().stream().map(GroupType::groupName).toList();
        }

        /** One page of a group's members; {@code next} is null for the first one. */
        public Page members(String group, String next) {
            var answer = call("ListUsersInGroup", () -> client.listUsersInGroup(r -> r.userPoolId(poolId).groupName(group)
                    .limit(PAGE).nextToken(next)));
            return new Page(answer.users().stream().map(Cognito::member).toList(), answer.nextToken());
        }

        // --- the first-admin job only: the API's task role doesn't allow these ---

        /** Turns session tracking on: the tokens then name their session, so a sign-out can end just that one. */
        void turnOnSessionTracking() {
            call("SetUserPoolSessionConfiguration", () -> client.setUserPoolSessionConfiguration(r -> r.userPoolId(poolId)
                    .userSessionTracking(UserSessionTrackingType.ENABLED).tokenSession(t -> t.maxPerUser(MAX_SESSIONS))));
        }

        /** Makes a group; false when it exists already. */
        boolean createGroup(String group) {
            return call("CreateGroup", () -> {
                try {
                    client.createGroup(r -> r.userPoolId(poolId).groupName(group));
                    return true;
                } catch (GroupExistsException exists) {
                    return false;
                }
            });
        }

        // --- answers ---

        private Tokens tokens(AuthenticationResultType result, String challenge) {
            if (result == null || result.accessToken() == null) { // the pool's settings have drifted, e.g. a second factor
                EventLog.error("unexpected_challenge", "challenge", challenge, "request_id", requestId);
                throw new IdpUnavailable();
            }
            return new Tokens(result.accessToken(), result.refreshToken());
        }

        private <T> T call(String operation, Callable<T> call) {
            hold();
            try {
                return Deadline.call(limit, call, this::release);
            } catch (ExecutionException failed) {
                throw answerTo(operation, failed.getCause());
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
                throw unavailable(operation, stopped);
            } catch (TimeoutException | RuntimeException noAnswer) { // too late, or no thread could be started
                throw unavailable(operation, noAnswer);
            }
        }

        private IdpException answerTo(String operation, Throwable failed) {
            // By class, never by the error code or the HTTP status: IAM's own refusals look much like Cognito's, and
            // "already ended" would then be said of a session that lives on.
            if (operation.equals(REVOKE) && (failed instanceof ResourceNotFoundException || failed instanceof UserNotFoundException)) {
                return new SessionGone();
            }
            // Only these check who somebody is. From any other call the same errors mean that the call itself went wrong.
            boolean checksPerson = operation.equals(SIGN_IN) || operation.equals(FIRST_PASSWORD);
            return switch (failed) {
                case NotAuthorizedException refused when checksPerson -> new Refused(reason(refused));
                case UserNotFoundException _, PasswordResetRequiredException _, UserNotConfirmedException _ when checksPerson ->
                    new Refused("refused");
                case UsernameExistsException _ -> new Taken();
                case InvalidPasswordException _ -> new BadPassword();
                case OperationNotEnabledException _ -> {
                    EventLog.error("session_tracking_off", "operation", operation, "request_id", requestId);
                    yield new TrackingOff();
                }
                case FeatureUnavailableInTierException _ -> new PoolTier();
                case TooManyRequestsException _, LimitExceededException _ -> busy(operation);
                case AwsServiceException throttled when throttled.isThrottlingException() -> busy(operation);
                default -> unavailable(operation, failed);
            };
        }

        private IdpBusy busy(String operation) {
            EventLog.warn("idp_busy", "operation", operation, "request_id", requestId);
            return new IdpBusy();
        }

        private IdpUnavailable unavailable(String operation, Throwable failed) {
            EventLog.error("idp_unavailable", "operation", operation, "error", EventLog.errorName(failed),
                    "request_id", requestId);
            return new IdpUnavailable();
        }
    }

    /** Why Cognito refused, from its exact messages; the message itself is never kept: it can name the person. */
    private static String reason(AwsServiceException refused) {
        var details = refused.awsErrorDetails();
        return switch (details == null || details.errorMessage() == null ? "" : details.errorMessage()) {
            case "Password attempts exceeded" -> "locked";
            case "User is disabled." -> "disabled";
            case "Temporary password has expired and must be reset by an administrator." -> "temporary_password_expired";
            default -> "refused";
        };
    }

    private static Member member(UserType user) {
        var sub = user.attributes().stream().filter(a -> "sub".equals(a.name())).map(AttributeType::value).findFirst();
        return new Member(sub.orElse(null), user.username(), Boolean.TRUE.equals(user.enabled()),
                user.userStatus() == UserStatusType.FORCE_CHANGE_PASSWORD);
    }
}
