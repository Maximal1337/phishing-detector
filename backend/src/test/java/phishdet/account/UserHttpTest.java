package phishdet.account;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.stream.IntStream;
import java.util.stream.StreamSupport;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;

import phishdet.account.FakePool.Person;
import phishdet.config.Env;
import phishdet.log.EventLog;
import phishdet.testing.FakeCognito;
import phishdet.testing.Http;
import phishdet.testing.Http.Response;
import software.amazon.awssdk.awscore.AwsRequest;
import software.amazon.awssdk.core.exception.ApiCallTimeoutException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.*;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The accounts of an organisation over HTTP, with a pool that has two organisations. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(FakeSignIn.class)
@Timeout(120)
class UserHttpTest {

    private static final String BUSY = "sign-in is busy, try again in a few seconds";
    private static final String UNAVAILABLE = "the sign-in service is unavailable, try again in a minute";
    private static final String CLEARED = "=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict";
    /** The calls that change something. */
    private static final List<String> CHANGES = List.of("AdminCreateUser", "AdminAddUserToGroup", "AdminRemoveUserFromGroup",
            "AdminSetUserPassword", "AdminUserGlobalSignOut", "AdminDisableUser", "AdminEnableUser");

    @TestConfiguration
    static class Config {
        @Bean
        @Primary
        Env testEnv() {
            var values = new HashMap<>(FakeSignIn.SETTINGS);
            values.put("DETECTOR_URL", "http://127.0.0.1:9");
            return new Env(values);
        }
    }

    @LocalServerPort
    int port;
    @Autowired
    FakeCognito cognito;
    private EventLog.Capture log;
    private FakePool pool;
    private Person olga;
    private Person ben;
    private Person stranger;
    private String admin;

    @BeforeEach
    void start() {
        cognito.reset();
        pool = new FakePool(cognito);
        olga = pool.add("olga@acme", Role.ADMIN);
        ben = pool.add("ben@acme", Role.EMPLOYEE);
        stranger = pool.add("ben@globex", Role.EMPLOYEE);
        admin = pool.cookie("olga@acme", Duration.ZERO);
        log = EventLog.capture();
    }

    /** Whatever a test did: no call for an admin of acme names a person or a group of another organisation. */
    @AfterEach
    void everyCallNamesOnlyTheOwnOrganisation() {
        log.close();
        for (var call : cognito.calls) {
            var request = (AwsRequest) call.request();
            request.getValueForField("Username", String.class).ifPresent(name -> assertThat(name).endsWith("@acme"));
            request.getValueForField("GroupName", String.class).ifPresent(name -> assertThat(name).startsWith("acme:"));
        }
    }

    // --- requests ---

    private Response send(String method, String path, String cookie, Object body) {
        var headers = new HashMap<String, String>(Map.of("Cookie", cookie));
        if (body != null) {
            headers.put("Content-Type", "application/json");
        }
        return new Http(port, "").send(method, path, body == null ? null : JsonMapper.shared().writeValueAsBytes(body), headers);
    }

    private Response list() {
        return send("GET", "/api/users", admin, null);
    }

    private Response create(Object... fields) {
        return send("POST", "/api/users", admin, FakePool.json(fields));
    }

    private Response change(Person person, Object... fields) {
        return send("PATCH", "/api/users/" + person.sub, admin, FakePool.json(fields));
    }

    private Response reset(Person person) {
        return send("POST", "/api/users/" + person.sub + "/password", admin, null);
    }

    private static void assertError(Response response, int status, String message) {
        assertThat(response.status()).as(response.text()).isEqualTo(status);
        assertThat(response.text()).isEqualTo(JsonMapper.shared().writeValueAsString(Map.of("error", message)));
    }

    private static List<JsonNode> users(Response response) {
        assertThat(response.status()).as(response.text()).isEqualTo(200);
        return StreamSupport.stream(response.json().get("users").spliterator(), false).toList();
    }

    private static List<String> logins(Response response) {
        return users(response).stream().map(user -> user.get("login").stringValue()).toList();
    }

    private static String row(Person person, String role) {
        return "{\"id\":\"%s\",\"login\":\"%s\",\"role\":%s,\"disabled\":%s,\"must_change_password\":%s}".formatted(person.sub,
                person.username.split("@")[0], role == null ? null : '"' + role + '"', !person.enabled, person.temporary);
    }

    /** The "user" object of an answer to a change. */
    private static String user(Person person, String role) {
        return "{\"id\":\"%s\",\"login\":\"%s\",\"organisation\":\"acme\",\"role\":%s}".formatted(person.sub,
                person.username.split("@")[0], role == null ? null : '"' + role + '"');
    }

    private List<String> changes() {
        return cognito.operations().stream().filter(CHANGES::contains).toList();
    }

    private Map<String, Object> line(Response response) {
        return log.events("request").stream().filter(e -> response.header("X-Request-Id").equals(e.get("request_id")))
                .findFirst().orElseThrow();
    }

    // --- the list ---

    @Test
    void theListHasTheOwnPeopleSortedByLogin() {
        var ann = pool.add("ann@acme", Role.ANALYST);
        ann.enabled = false;
        ben.temporary = true;
        var both = pool.add("cy@acme", Role.ANALYST, Role.EMPLOYEE); // a change of role broke off
        pool.add("nobody@acme"); // a create broke off
        pool.groups.get("acme:employee").add("ben@globex"); // nobody puts them there, and still they aren't shown
        var response = list();
        assertThat(response.status()).isEqualTo(200);
        assertThat(response.text()).isEqualTo("{\"users\":[" + String.join(",", row(ann, "analyst"), row(ben, "employee"),
                row(both, null), row(olga, "admin")) + "],\"truncated\":false}");
        assertThat(cognito.requests(ListUsersInGroupRequest.class)).extracting(ListUsersInGroupRequest::groupName)
                .containsExactly("acme:admin", "acme:analyst", "acme:employee");
        assertThat(cognito.operations()).as("a list needs no refresh").containsOnly("ListUsersInGroup");
        assertThat(response.header("Cache-Control")).isEqualTo("no-store");
    }

    @Test
    void theListIsCutAtAThousandButNeverTheAdminsAndNeverASearch() {
        var admins = IntStream.range(0, 70).mapToObj(i -> pool.add("admin-%02d@acme".formatted(i), Role.ADMIN)).toList();
        var others = IntStream.range(0, 999).mapToObj(i -> pool.add("p%04d@acme".formatted(i), Role.EMPLOYEE)).toList();
        var whole = list(); // 1,000 with ben
        assertThat(users(whole)).hasSize(71 + 1_000);
        assertThat(whole.json().get("truncated").booleanValue()).isFalse();
        assertThat(cognito.requests(ListUsersInGroupRequest.class)).allSatisfy(r -> assertThat(r.limit()).isEqualTo(60));

        var last = pool.add("zoe@acme", Role.EMPLOYEE);
        var cut = list();
        assertThat(logins(cut)).hasSize(71 + 1_000).contains("admin-69", "p0998").doesNotContain("zoe");
        assertThat(cut.json().get("truncated").booleanValue()).isTrue();
        assertThat(change(last, "disabled", true).status()).isEqualTo(200);
        assertThat(last.enabled).isFalse();
        assertThat(admins).hasSize(70);
        assertThat(others).allSatisfy(person -> assertThat(person.enabled).isTrue());
    }

    // --- adding a person ---

    @Test
    void aNewPersonGetsATemporaryPasswordThatIsShownOnce() {
        var response = create("login", " Eva ", "role", "Analyst", "org", "globex", "organisation", "globex");
        assertThat(response.status()).as(response.text()).isEqualTo(201);
        var eva = pool.people.get("eva@acme");
        assertThat(eva.password).matches("[a-z2-9]{20}");
        assertThat(response.text()).isEqualTo("{\"user\":" + user(eva, "analyst") + ",\"temporary_password\":\"" + eva.password + "\"}");
        assertThat(eva.temporary).isTrue();
        assertThat(pool.groupsOf("eva@acme")).containsExactly("acme:analyst");
        assertThat(cognito.operations()).containsExactly("AdminInitiateAuth", "AdminCreateUser", "AdminAddUserToGroup");
        assertThat(cognito.requests(AdminCreateUserRequest.class).getFirst().messageAction()).isEqualTo(MessageActionType.SUPPRESS);
        assertThat(response.all("Set-Cookie")).as("the admin's own refreshed sign-in").singleElement().asString()
                .startsWith(SessionCookies.ACCESS + "=");
        assertThat(line(response)).containsEntry("target_user_sub", eva.sub).containsEntry("role", "analyst")
                .containsEntry("org", "acme").containsEntry("user_sub", olga.sub).containsEntry("status", 201);
        assertThat(log.lines().toString()).doesNotContain("eva").doesNotContain(eva.password);
    }

    @Test
    void aTakenNameIsRefusedAndABrokenCreateIsFinishedByTheNextOne() {
        assertError(create("login", "ben", "role", "admin"), 409, "this name is taken; if you have just added this person,"
                + " reset their password");
        assertThat(pool.groupsOf("ben@acme")).containsExactly("acme:employee");
        assertThat(ben.temporary).as("their password stays").isFalse();

        for (int i = 0; i < 60; i++) { // so the one who is added is on the second page of the group's members
            pool.add("p%02d@acme".formatted(i), Role.EMPLOYEE);
        }
        breakTheCreateOf("eva", "employee");
        assertThat(logins(list())).doesNotContain("eva");
        var eva = pool.people.get("eva@acme");
        var first = eva.password;
        var again = create("login", "eva", "role", "employee");
        assertThat(again.status()).isEqualTo(201);
        assertThat(eva.password).isNotEqualTo(first).isEqualTo(again.json().get("temporary_password").stringValue());
        assertThat(again.json().get("user").get("id").stringValue()).isEqualTo(eva.sub);
        assertThat(eva.temporary).isTrue();
        assertThat(line(again)).containsEntry("target_user_sub", eva.sub).containsEntry("role", "employee");
    }

    /** Cognito doesn't answer when the new person should get the role. */
    private void breakTheCreateOf(String login, String role) {
        cognito.on("AdminAddUserToGroup", ApiCallTimeoutException.create(2_000));
        var broken = create("login", login, "role", role);
        assertError(broken, 503, UNAVAILABLE);
        assertThat(line(broken)).as("who was made, and as what").containsEntry("role", role)
                .containsEntry("target_user_sub", pool.people.get(login + "@acme").sub);
        cognito.on("AdminAddUserToGroup", request -> {
            var asked = (AdminAddUserToGroupRequest) request;
            pool.groups.computeIfAbsent(asked.groupName(), name -> new ArrayList<>()).add(asked.username());
            return AdminAddUserToGroupResponse.builder().build();
        });
    }

    /** Only this answer holds the password, so what is only nice to know doesn't take it away. */
    @Test
    void aFinishedCreateGivesThePasswordAlsoWithoutTheId() {
        breakTheCreateOf("eva", "admin");
        cognito.on("ListUsersInGroup", ApiCallTimeoutException.create(2_000));
        var again = create("login", "eva", "role", "admin");
        assertThat(again.status()).as(again.text()).isEqualTo(201);
        assertThat(again.json().get("temporary_password").stringValue()).isEqualTo(pool.people.get("eva@acme").password);
        assertThat(again.json().get("user").get("id").isNull()).isTrue();
        assertThat(line(again)).containsEntry("role", "admin").containsEntry("target_user_sub", null);
    }

    @Test
    void aBadBodyIsRefusedWithoutACall() {
        for (var login : List.of("", "-ben", "ben@acme", "ben:x", "b en", "bén", "x".repeat(33))) {
            assertError(create("login", login, "role", "employee"), 400, UserController.BAD_LOGIN);
        }
        for (var role : List.of("", "owner", "acme:admin")) {
            assertError(create("login", "eva", "role", role), 400, UserController.BAD_ROLE);
            assertError(change(ben, "role", role), 400, UserController.BAD_ROLE);
        }
        assertError(create("login", "eva"), 400, "bad request");
        assertError(create("login", 5, "role", "employee"), 400, "bad request");
        assertError(change(ben), 400, "send either role or disabled");
        assertError(change(ben, "role", "analyst", "disabled", true), 400, "send either role or disabled");
        assertError(change(ben, "disabled", "true"), 400, "bad request");
        assertError(change(ben, "disabled", null), 400, "bad request");
        assertThat(cognito.calls).isEmpty();
    }

    // --- changing a person ---

    @Test
    void aNewRoleComesBeforeTheOldOneGoesAndEndsTheSessions() {
        var response = change(ben, "role", "analyst");
        assertThat(response.status()).as(response.text()).isEqualTo(200);
        assertThat(response.text()).isEqualTo("{\"user\":" + user(ben, "analyst") + "}");
        assertThat(pool.groupsOf("ben@acme")).containsExactly("acme:analyst");
        assertThat(changes()).containsExactly("AdminAddUserToGroup", "AdminRemoveUserFromGroup", "AdminUserGlobalSignOut");
        assertThat(line(response)).containsEntry("target_user_sub", ben.sub).containsEntry("role", "analyst");

        cognito.calls.clear();
        assertThat(change(ben, "role", "analyst").status()).as("the same role again").isEqualTo(200);
        assertThat(changes()).as("the call before may have broken off at the sign-out").containsExactly("AdminUserGlobalSignOut");
    }

    @Test
    void aChangeOfRoleThatBrokeOffIsRepairedByTheSameCall() {
        cognito.on("AdminRemoveUserFromGroup", ApiCallTimeoutException.create(2_000));
        assertError(change(ben, "role", "analyst"), 503, UNAVAILABLE);
        assertThat(users(list()).getFirst().get("role").isNull()).as("two roles are none").isTrue();
        assertThat(change(ben, "disabled", false).text()).isEqualTo("{\"user\":" + user(ben, null) + "}");
        cognito.on("AdminRemoveUserFromGroup", request -> {
            pool.groups.get(((AdminRemoveUserFromGroupRequest) request).groupName()).remove("ben@acme");
            return AdminRemoveUserFromGroupResponse.builder().build();
        });
        cognito.calls.clear();
        assertThat(change(ben, "role", "analyst").status()).isEqualTo(200);
        assertThat(pool.groupsOf("ben@acme")).containsExactly("acme:analyst");
        assertThat(changes()).containsExactly("AdminRemoveUserFromGroup", "AdminUserGlobalSignOut");

        pool.groups.get("acme:employee").add("ben@acme");
        assertThat(change(ben, "role", "admin").status()).isEqualTo(200);
        assertThat(pool.groupsOf("ben@acme")).as("a third role takes both others away").containsExactly("acme:admin");
    }

    @Test
    void disablingEndsTheSessionsAndEnablingDoesNotStartThem() {
        var disabled = change(ben, "disabled", true);
        assertThat(disabled.text()).isEqualTo("{\"user\":" + user(ben, "employee") + "}");
        assertThat(ben.enabled).isFalse();
        assertThat(changes()).containsExactly("AdminUserGlobalSignOut", "AdminDisableUser");
        assertThat(line(disabled)).containsEntry("target_user_sub", ben.sub).containsEntry("disabled", true);
        cognito.calls.clear();
        var enabled = change(ben, "disabled", false);
        assertThat(enabled.status()).as(enabled.text()).isEqualTo(200);
        assertThat(ben.enabled).isTrue();
        assertThat(changes()).containsExactly("AdminEnableUser");
    }

    @Test
    void aResetGivesANewTemporaryPasswordAndEndsTheSessions() {
        var response = reset(ben);
        assertThat(response.status()).as(response.text()).isEqualTo(200);
        assertThat(response.text()).isEqualTo("{\"temporary_password\":\"" + ben.password + "\"}");
        assertThat(ben.password).matches("[a-z2-9]{20}");
        assertThat(ben.temporary).isTrue();
        assertThat(changes()).containsExactly("AdminSetUserPassword", "AdminUserGlobalSignOut");
        assertThat(line(response)).containsEntry("target_user_sub", ben.sub);
        assertThat(log.lines().toString()).doesNotContain(ben.password).doesNotContain("ben");
    }

    @Test
    void aResetThatBreaksOffSaysThatTheOldPasswordMayBeGone() {
        var unknown = "the old password may not work any more; reset it again";
        var throttled = FakeCognito.error(TooManyRequestsException.builder(), "x", TooManyRequestsException.class);
        cognito.on("AdminSetUserPassword", ApiCallTimeoutException.create(2_000));
        assertError(reset(ben), 503, unknown);
        cognito.on("AdminSetUserPassword", throttled);
        assertError(reset(ben), 503, BUSY); // refused, so nothing has changed
        cognito.on("AdminSetUserPassword", AdminSetUserPasswordResponse.builder().build());
        for (var failure : List.of(ApiCallTimeoutException.create(2_000), throttled)) {
            cognito.on("AdminUserGlobalSignOut", failure);
            assertError(reset(ben), 503, unknown);
        }
    }

    // --- whom an admin can't reach ---

    @Test
    void somebodyOfAnotherOrganisationIsAsUnknownAsNobody() {
        for (var id : List.of(stranger.sub, UUID.randomUUID().toString(), "x%22", "x", ben.sub.toUpperCase(java.util.Locale.ROOT),
                "ben", "ben@globex")) {
            for (var answer : List.of(send("PATCH", "/api/users/" + id, admin, Map.of("disabled", true)),
                    send("PATCH", "/api/users/" + id, admin, Map.of("role", "admin")),
                    send("POST", "/api/users/" + id + "/password", admin, null))) {
                assertError(answer, 404, "not found");
            }
        }
        for (var id : List.of("../x", "..%2Fx", "%2e%2e/x")) { // Tomcat and Spring Security's firewall take no such path
            assertThat(send("PATCH", "/api/users/" + id, admin, Map.of("disabled", true)).status()).as(id).isEqualTo(400);
        }
        assertThat(changes()).isEmpty();
        assertThat(stranger.enabled).isTrue();
    }

    @Test
    void anAdminCannotChangeTheirOwnAccountHere() {
        for (var answer : List.of(change(olga, "disabled", true), change(olga, "role", "employee"), reset(olga))) {
            assertError(answer, 409, "you can't change your own account here");
        }
        assertThat(cognito.calls).isEmpty();
    }

    // --- a write asks first whether the caller is still an admin ---

    private List<Response> writes(String cookie) {
        return List.of(send("POST", "/api/users", cookie, Map.of("login", "eva", "role", "admin")),
                send("PATCH", "/api/users/" + ben.sub, cookie, Map.of("disabled", true)),
                send("POST", "/api/users/" + ben.sub + "/password", cookie, null));
    }

    private static void assertSignedOut(Response answer) {
        assertError(answer, 401, "authentication required");
        assertThat(answer.all("Set-Cookie")).endsWith(SessionCookies.ACCESS + CLEARED, SessionCookies.REFRESH + CLEARED);
    }

    @Test
    void anAdminWhoHasJustBeenSignedOutCannotWriteAnyMore() {
        olga.enabled = false;
        cognito.on("AdminInitiateAuth", FakeCognito.notAuthorized("Refresh Token has been revoked"));
        assertThat(writes(admin)).allSatisfy(UserHttpTest::assertSignedOut);
        var withoutRefresh = admin.substring(0, admin.indexOf("; "));
        assertThat(writes(withoutRefresh)).allSatisfy(UserHttpTest::assertSignedOut);
        assertThat(changes()).isEmpty();
    }

    @Test
    void anAdminWhoHasJustBecomeAnAnalystCannotWriteAnyMore() {
        pool.groups.get("acme:admin").remove("olga@acme");
        pool.groups.put("acme:analyst", new ArrayList<>(List.of("olga@acme")));
        assertThat(writes(admin)).allSatisfy(answer -> {
            assertError(answer, 403, "not allowed");
            assertThat(answer.all("Set-Cookie")).as("the token with the new role").singleElement().asString()
                    .startsWith(SessionCookies.ACCESS + "=").doesNotContain("Max-Age");
        });
        assertThat(changes()).isEmpty();
    }

    @Test
    void anOutageAtTheRefreshChangesNothingAndKeepsTheCookies() {
        cognito.on("AdminInitiateAuth", ApiCallTimeoutException.create(2_000));
        assertThat(writes(admin)).allSatisfy(answer -> {
            assertError(answer, 503, UNAVAILABLE);
            assertThat(answer.all("Set-Cookie")).isEmpty();
        });
        assertThat(changes()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"GET", "POST"})
    void twoAdminsAtWorkLeaveThePlacesOfTheOthers(String method) throws Exception {
        var release = new CountDownLatch(1);
        var people = ListUsersInGroupResponse.builder().build();
        cognito.on("ListUsersInGroup", request -> {
            try {
                release.await();
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
            }
            return people;
        });
        try (var threads = Executors.newCachedThreadPool()) {
            try {
                var held = List.of(threads.submit(this::list), threads.submit(this::list));
                while (cognito.requests(ListUsersInGroupRequest.class).size() < 2) {
                    Thread.sleep(10);
                }
                var third = method.equals("GET") ? list() : create("login", "eva", "role", "employee");
                assertError(third, 503, BUSY);
                assertThat(third.header("Retry-After")).isEqualTo("2");
                var stale = pool.cookie("ben@acme", Duration.ofSeconds(301));
                assertThat(send("GET", "/api/session", stale, null).status()).as("a refresh").isEqualTo(200);
                release.countDown();
                for (var answer : held) {
                    assertThat(answer.get().status()).isEqualTo(200);
                }
            } finally {
                release.countDown();
            }
        }
    }

    @Test
    void anAdminsResetWorksWhileTwoSignInsHang() throws Exception {
        var release = new CountDownLatch(1);
        cognito.on("AdminInitiateAuth", request -> {
            var asked = (AdminInitiateAuthRequest) request;
            if (asked.authFlow() == AuthFlowType.ADMIN_USER_PASSWORD_AUTH) {
                try {
                    release.await();
                } catch (InterruptedException stopped) {
                    Thread.currentThread().interrupt();
                }
                return FakeCognito.notAuthorized("Incorrect username or password.");
            }
            return FakeCognito.tokens(pool.token(olga, Duration.ZERO), null);
        });
        try (var threads = Executors.newCachedThreadPool()) {
            try {
                var signIn = Map.of("name", "ben@acme", "password", "a wrong password");
                var held = List.of(threads.submit(() -> send("POST", "/api/session", admin, signIn)),
                        threads.submit(() -> send("POST", "/api/session", admin, signIn)));
                while (cognito.requests(AdminInitiateAuthRequest.class).size() < 2) {
                    Thread.sleep(10);
                }
                assertThat(reset(ben).status()).isEqualTo(200);
                release.countDown();
                for (var answer : held) {
                    assertThat(answer.get().status()).isEqualTo(401);
                }
            } finally {
                release.countDown();
            }
        }
    }
}
