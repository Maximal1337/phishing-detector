package phishdet.account;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import com.nimbusds.jwt.JWTClaimsSet;

import phishdet.testing.FakeCognito;
import software.amazon.awssdk.services.cognitoidentityprovider.model.*;

/** People and groups behind FakeCognito: its answers to an admin's calls follow from the calls before them. */
final class FakePool {

    static final class Person {
        final String username;
        final String sub = UUID.randomUUID().toString();
        boolean enabled = true;
        boolean temporary;
        String password;
        private JWTClaimsSet signedIn;

        Person(String username) {
            this.username = username;
        }
    }

    final Map<String, Person> people = new LinkedHashMap<>();
    final Map<String, List<String>> groups = new TreeMap<>();
    int page = 60;

    FakePool(FakeCognito cognito) {
        cognito.on("ListUsersInGroup", request -> list((ListUsersInGroupRequest) request));
        cognito.on("AdminListGroupsForUser", request -> {
            var username = ((AdminListGroupsForUserRequest) request).username();
            return FakeCognito.groups(groups.keySet().stream().filter(group -> groups.get(group).contains(username)).toArray(String[]::new));
        });
        cognito.on("AdminCreateUser", request -> {
            var asked = (AdminCreateUserRequest) request;
            if (people.containsKey(asked.username())) {
                return FakeCognito.error(UsernameExistsException.builder(), asked.username(), UsernameExistsException.class);
            }
            var person = add(asked.username());
            person.temporary = true;
            person.password = asked.temporaryPassword();
            return AdminCreateUserResponse.builder().user(u -> u.username(person.username).attributes(FakeCognito.sub(person.sub))).build();
        });
        cognito.on("AdminAddUserToGroup", request -> {
            var asked = (AdminAddUserToGroupRequest) request;
            groups.computeIfAbsent(asked.groupName(), name -> new ArrayList<>()).add(asked.username());
            return AdminAddUserToGroupResponse.builder().build();
        });
        cognito.on("AdminRemoveUserFromGroup", request -> {
            var asked = (AdminRemoveUserFromGroupRequest) request;
            groups.get(asked.groupName()).remove(asked.username());
            return AdminRemoveUserFromGroupResponse.builder().build();
        });
        cognito.on("AdminDisableUser", request -> {
            people.get(((AdminDisableUserRequest) request).username()).enabled = false;
            return AdminDisableUserResponse.builder().build();
        });
        cognito.on("AdminEnableUser", request -> {
            people.get(((AdminEnableUserRequest) request).username()).enabled = true;
            return AdminEnableUserResponse.builder().build();
        });
        cognito.on("AdminSetUserPassword", request -> {
            var asked = (AdminSetUserPasswordRequest) request;
            people.get(asked.username()).password = asked.password();
            people.get(asked.username()).temporary = !asked.permanent();
            return AdminSetUserPasswordResponse.builder().build();
        });
        cognito.on("AdminUserGlobalSignOut", request -> {
            people.get(((AdminUserGlobalSignOutRequest) request).username()).signedIn = null;
            return AdminUserGlobalSignOutResponse.builder().build();
        });
        cognito.on("AdminInitiateAuth", request -> { // only refreshes: the refresh token is the person's name
            var person = people.get(((AdminInitiateAuthRequest) request).authParameters().get("REFRESH_TOKEN"));
            return person.signedIn == null ? FakeCognito.notAuthorized("Refresh Token has been revoked")
                    : FakeCognito.tokens(token(person, Duration.ZERO), null);
        });
    }

    Person add(String username, Role... roles) {
        var person = new Person(username);
        people.put(username, person);
        for (var role : roles) {
            groups.computeIfAbsent(Names.group(username.split("@")[1], role), name -> new ArrayList<>()).add(username);
        }
        return person;
    }

    List<String> groupsOf(String username) {
        return groups.keySet().stream().filter(group -> groups.get(group).contains(username)).toList();
    }

    /** Signs the person in and gives the Cookie header of their browser. */
    String cookie(String username, Duration age) {
        var person = people.get(username);
        person.signedIn = FakeSignIn.claims(username, Role.EMPLOYEE, Duration.ZERO).subject(person.sub).build();
        return FakeSignIn.cookie(token(person, age), username);
    }

    /** With the roles the person has now, as Cognito writes it. */
    String token(Person person, Duration age) {
        var claims = FakeSignIn.claims(person.username, Role.EMPLOYEE, age).subject(person.sub)
                .claim("sid", person.signedIn.getClaim("sid")).claim("cognito:groups", groupsOf(person.username));
        return FakeSignIn.MINT.sign(claims.build());
    }

    private ListUsersInGroupResponse list(ListUsersInGroupRequest request) {
        var members = groups.getOrDefault(request.groupName(), List.of());
        int from = request.nextToken() == null ? 0 : Integer.parseInt(request.nextToken());
        int to = Math.min(from + page, members.size());
        var users = members.subList(from, to).stream().map(people::get).map(person -> UserType.builder()
                .username(person.username).enabled(person.enabled).attributes(FakeCognito.sub(person.sub))
                .userStatus(person.temporary ? UserStatusType.FORCE_CHANGE_PASSWORD : UserStatusType.CONFIRMED).build()).toList();
        return ListUsersInGroupResponse.builder().users(users).nextToken(to < members.size() ? String.valueOf(to) : null).build();
    }

    static Map<String, Object> json(Object... pairs) {
        var map = new HashMap<String, Object>();
        for (int i = 0; i < pairs.length; i += 2) {
            map.put((String) pairs[i], pairs[i + 1]);
        }
        return map;
    }
}
