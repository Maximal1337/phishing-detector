package phishdet.testing;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import java.util.stream.Stream;

import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.services.cognitoidentityprovider.CognitoIdentityProviderClient;
import software.amazon.awssdk.services.cognitoidentityprovider.model.*;

/**
 * Amazon Cognito's client without a Cognito: it records every call and answers what the test told it to. It has only the
 * operations the API and the first-admin job may use; any other one throws UnsupportedOperationException, the SDK
 * interface's own default, which nothing in the API catches.
 */
public final class FakeCognito implements CognitoIdentityProviderClient {

    public record Call(String operation, Object request) {
    }

    public final List<Call> calls = new CopyOnWriteArrayList<>();
    private final Map<String, Function<Object, Object>> answers = new ConcurrentHashMap<>();

    /** From now on this operation answers like this: a response to return, or an exception to throw. */
    public FakeCognito on(String operation, Function<Object, Object> answer) {
        answers.put(operation, answer);
        return this;
    }

    public FakeCognito on(String operation, Object answer) {
        return on(operation, request -> answer);
    }

    /** Forgets the calls and the answers. */
    public void reset() {
        calls.clear();
        answers.clear();
    }

    public List<String> operations() {
        return calls.stream().map(Call::operation).toList();
    }

    /** The requests of one operation, in order. */
    public <T> List<T> requests(Class<T> type) {
        return calls.stream().map(Call::request).filter(type::isInstance).map(type::cast).toList();
    }

    /** An error as Cognito sends it: its message in the details, and in the exception's own text. */
    public static <E extends AwsServiceException> E error(AwsServiceException.Builder builder, String message, Class<E> type) {
        var name = type.getSimpleName();
        return type.cast(builder.awsErrorDetails(AwsErrorDetails.builder().errorCode(name).errorMessage(message).build())
                .message(message).statusCode(400).build());
    }

    public static NotAuthorizedException notAuthorized(String message) {
        return error(NotAuthorizedException.builder(), message, NotAuthorizedException.class);
    }

    public static AdminInitiateAuthResponse tokens(String access, String refresh) {
        return AdminInitiateAuthResponse.builder()
                .authenticationResult(r -> r.accessToken(access).refreshToken(refresh).idToken("the-id-token")).build();
    }

    /** The one attribute of a person that the API reads. */
    public static AttributeType sub(String value) {
        return AttributeType.builder().name("sub").value(value).build();
    }

    /** What AdminListGroupsForUser answers. */
    public static AdminListGroupsForUserResponse groups(String... names) {
        return AdminListGroupsForUserResponse.builder()
                .groups(Stream.of(names).map(name -> GroupType.builder().groupName(name).build()).toList()).build();
    }

    private <T> T answer(String operation, Object request, T ok) {
        calls.add(new Call(operation, request));
        var answer = answers.getOrDefault(operation, any -> ok).apply(request);
        if (answer instanceof RuntimeException failure) {
            throw failure;
        }
        @SuppressWarnings("unchecked")
        var response = (T) answer;
        return response;
    }

    @Override
    public AdminInitiateAuthResponse adminInitiateAuth(AdminInitiateAuthRequest request) {
        // As Cognito without rotation: a refresh brings no new refresh token.
        return answer("AdminInitiateAuth", request,
                tokens("access", request.authFlow() == AuthFlowType.REFRESH_TOKEN_AUTH ? null : "refresh"));
    }

    @Override
    public AdminRespondToAuthChallengeResponse adminRespondToAuthChallenge(AdminRespondToAuthChallengeRequest request) {
        return answer("AdminRespondToAuthChallenge", request, AdminRespondToAuthChallengeResponse.builder()
                .authenticationResult(r -> r.accessToken("access").refreshToken("refresh")).build());
    }

    @Override
    public AdminUserGlobalSignOutResponse adminUserGlobalSignOut(AdminUserGlobalSignOutRequest request) {
        return answer("AdminUserGlobalSignOut", request, AdminUserGlobalSignOutResponse.builder().build());
    }

    @Override
    public AdminRevokeUserSessionResponse adminRevokeUserSession(AdminRevokeUserSessionRequest request) {
        return answer("AdminRevokeUserSession", request, AdminRevokeUserSessionResponse.builder().build());
    }

    @Override
    public AdminSetUserPasswordResponse adminSetUserPassword(AdminSetUserPasswordRequest request) {
        return answer("AdminSetUserPassword", request, AdminSetUserPasswordResponse.builder().build());
    }

    @Override
    public AdminCreateUserResponse adminCreateUser(AdminCreateUserRequest request) {
        return answer("AdminCreateUser", request, AdminCreateUserResponse.builder()
                .user(u -> u.username(request.username()).attributes(sub("a-new-sub"))).build());
    }

    @Override
    public AdminAddUserToGroupResponse adminAddUserToGroup(AdminAddUserToGroupRequest request) {
        return answer("AdminAddUserToGroup", request, AdminAddUserToGroupResponse.builder().build());
    }

    @Override
    public AdminRemoveUserFromGroupResponse adminRemoveUserFromGroup(AdminRemoveUserFromGroupRequest request) {
        return answer("AdminRemoveUserFromGroup", request, AdminRemoveUserFromGroupResponse.builder().build());
    }

    @Override
    public AdminListGroupsForUserResponse adminListGroupsForUser(AdminListGroupsForUserRequest request) {
        return answer("AdminListGroupsForUser", request, AdminListGroupsForUserResponse.builder().build());
    }

    @Override
    public AdminDisableUserResponse adminDisableUser(AdminDisableUserRequest request) {
        return answer("AdminDisableUser", request, AdminDisableUserResponse.builder().build());
    }

    @Override
    public AdminEnableUserResponse adminEnableUser(AdminEnableUserRequest request) {
        return answer("AdminEnableUser", request, AdminEnableUserResponse.builder().build());
    }

    @Override
    public ListUsersInGroupResponse listUsersInGroup(ListUsersInGroupRequest request) {
        return answer("ListUsersInGroup", request, ListUsersInGroupResponse.builder().build());
    }

    @Override
    public SetUserPoolSessionConfigurationResponse setUserPoolSessionConfiguration(SetUserPoolSessionConfigurationRequest request) {
        return answer("SetUserPoolSessionConfiguration", request, SetUserPoolSessionConfigurationResponse.builder().build());
    }

    @Override
    public CreateGroupResponse createGroup(CreateGroupRequest request) {
        return answer("CreateGroup", request, CreateGroupResponse.builder().build());
    }

    @Override
    public String serviceName() {
        return SERVICE_NAME;
    }

    @Override
    public void close() {
    }
}
