package phishdet.account;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.context.annotation.Lazy;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import phishdet.account.IdpException.IdpUnavailable;
import phishdet.account.IdpException.Taken;
import phishdet.account.People.Person;
import phishdet.account.TokenVerifier.SignedIn;
import phishdet.web.ApiErrors;
import phishdet.web.JsonBody;
import phishdet.web.Requests;

/**
 * An admin's calls on the accounts of their own organisation, which comes from the token and from nowhere else (config/
 * SecurityConfig lets only admins in). Every write first asks Cognito whether the caller is still an admin, so somebody
 * who has just been removed can't use the last minutes of their token. A failure in between is a 503: the same call again
 * finishes the work, or, for a new person who had their role already, a reset of the password does. Nobody changes their
 * own account here, so an organisation doesn't lose its last admin by accident.
 */
@RestController
@Profile("!migrate & !first-admin")
@Lazy // needs the sign-in settings; without them SecurityConfig answers every /api/ path first
public class UserController {

    static final String BAD_LOGIN = "a login has 1 to 32 characters: a to z, 0 to 9, dot, hyphen and underscore, and starts"
            + " with a letter or a digit";
    static final String BAD_ROLE = "the role is employee, analyst or admin";
    static final String TAKEN = "this name is taken; if you have just added this person, reset their password";
    static final String RESET_UNKNOWN = "the old password may not work any more; reset it again";
    private static final Pattern ID = Pattern.compile("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"); // Cognito's "sub"

    private final Cognito cognito;
    private final Sessions sessions;
    private final SessionCookies cookies;

    public UserController(Cognito cognito, Sessions sessions, SessionCookies cookies) {
        this.cognito = cognito;
        this.sessions = sessions;
        this.cookies = cookies;
    }

    @GetMapping("/api/users")
    ResponseEntity<?> list(@AuthenticationPrincipal Account admin, HttpServletRequest request) {
        try (var calls = cognito.forAdmin(Requests.requestId(request))) {
            var people = new People(calls, admin.org()).read(People.MAX_LISTED);
            var answer = new LinkedHashMap<String, Object>();
            answer.put("users", people.sorted().map(Person::json).toList());
            answer.put("truncated", people.truncated());
            return ResponseEntity.ok(answer);
        }
    }

    /** Makes a person with a temporary password, which only this answer holds. */
    @PostMapping("/api/users")
    ResponseEntity<?> create(@AuthenticationPrincipal Account admin, HttpServletRequest request, HttpServletResponse response)
            throws IOException, KeysUnavailable {
        var body = JsonBody.read(request);
        var login = tidy(body.text("login"));
        var role = Role.of(tidy(body.text("role")));
        if (!Names.isLogin(login)) {
            return ApiErrors.body(HttpStatus.BAD_REQUEST, BAD_LOGIN);
        }
        if (role.isEmpty()) {
            return ApiErrors.body(HttpStatus.BAD_REQUEST, BAD_ROLE);
        }
        return write(admin, request, response, (calls, people) -> {
            var username = login + "@" + admin.org();
            var password = Passwords.temporary();
            String id = null;
            try {
                id = calls.createUser(username, password);
            } catch (Taken exists) {
                if (people.has(username)) {
                    return ApiErrors.body(HttpStatus.CONFLICT, TAKEN);
                }
                calls.setPassword(username, password, false); // an earlier create broke off before the role: finish it
            }
            log(request, id, "role", role.get().word()); // before the call that may break off
            calls.addToGroup(username, Names.group(admin.org(), role.get()));
            if (id == null) {
                try {
                    id = people.idOf(username, role.get());
                } catch (IdpException unknown) {
                    // The work is done, and only this answer holds the password: better without the id than not at all.
                }
                log(request, id, "role", role.get().word());
            }
            var answer = new LinkedHashMap<String, Object>();
            answer.put("user", new Account(id, admin.org(), login, role.get()).json());
            answer.put("temporary_password", password);
            return ResponseEntity.status(HttpStatus.CREATED).body(answer);
        });
    }

    /** Changes the role, or disables or enables the person. Both a new role and a disable end all their sessions. */
    @PatchMapping("/api/users/{id}")
    ResponseEntity<?> change(@PathVariable String id, @AuthenticationPrincipal Account admin, HttpServletRequest request,
            HttpServletResponse response) throws IOException, KeysUnavailable {
        var body = JsonBody.read(request);
        var word = body.textIfGiven("role");
        var disabled = body.flagIfGiven("disabled");
        if (word.isPresent() == disabled.isPresent()) {
            return ApiErrors.body(HttpStatus.BAD_REQUEST, "send either role or disabled");
        }
        var role = word.flatMap(given -> Role.of(tidy(given)));
        if (word.isPresent() && role.isEmpty()) {
            return ApiErrors.body(HttpStatus.BAD_REQUEST, BAD_ROLE);
        }
        return writeOn(id, admin, request, response, (calls, person) -> {
            var username = person.login() + "@" + admin.org();
            if (role.isPresent()) {
                log(request, id, "role", role.get().word());
                setRole(calls, username, person, role.get(), admin.org());
            } else {
                log(request, id, "disabled", disabled.get());
                if (disabled.get()) {
                    calls.signOutEverywhere(username);
                    calls.disable(username);
                } else {
                    calls.enable(username);
                }
            }
            return ResponseEntity.ok(Map.of("user", new Account(id, admin.org(), person.login(), role.orElse(person.role())).json()));
        });
    }

    /**
     * Adds the new role before it takes the others away: a call that breaks off leaves two roles, and two give no access.
     * The sessions end also when the person has the role already: the call before may have broken off just there.
     */
    private static void setRole(Cognito.Calls calls, String username, Person person, Role role, String org) {
        if (!person.roles().contains(role)) {
            calls.addToGroup(username, Names.group(org, role));
        }
        for (var old : person.roles()) {
            if (old != role) {
                calls.removeFromGroup(username, Names.group(org, old));
            }
        }
        calls.signOutEverywhere(username);
    }

    /**
     * Gives the person a new temporary password and ends all their sessions. When Cognito doesn't say that both are done, the
     * old password may be gone and nobody knows the new one.
     */
    @PostMapping("/api/users/{id}/password")
    ResponseEntity<?> resetPassword(@PathVariable String id, @AuthenticationPrincipal Account admin, HttpServletRequest request,
            HttpServletResponse response) throws KeysUnavailable {
        return writeOn(id, admin, request, response, (calls, person) -> {
            var username = person.login() + "@" + admin.org();
            var password = Passwords.temporary();
            log(request, id, null, null);
            boolean set = false;
            try {
                calls.setPassword(username, password, false);
                set = true;
                calls.signOutEverywhere(username);
            } catch (IdpException failed) {
                if (set || failed instanceof IdpUnavailable) {
                    return ApiErrors.body(HttpStatus.SERVICE_UNAVAILABLE, RESET_UNKNOWN);
                }
                throw failed; // busy: nothing has changed
            }
            return ResponseEntity.ok(Map.of("temporary_password", password));
        });
    }

    // --- what every write does first ---

    private interface Write<T> {
        ResponseEntity<?> with(Cognito.Calls calls, T on);
    }

    /** A write on one person: 404 for everybody who isn't in one of the organisation's groups, 409 for oneself. */
    private ResponseEntity<?> writeOn(String id, Account admin, HttpServletRequest request, HttpServletResponse response,
            Write<Person> write) throws KeysUnavailable {
        if (id.equals(admin.sub())) {
            return ApiErrors.body(HttpStatus.CONFLICT, "you can't change your own account here");
        }
        if (!ID.matcher(id).matches()) {
            return ApiErrors.body(HttpStatus.NOT_FOUND, "not found");
        }
        return write(admin, request, response, (calls, people) -> {
            var person = people.read(Integer.MAX_VALUE).byId(id);
            return person.isPresent() ? write.with(calls, person.get()) : ApiErrors.body(HttpStatus.NOT_FOUND, "not found");
        });
    }

    private ResponseEntity<?> write(Account admin, HttpServletRequest request, HttpServletResponse response, Write<People> write)
            throws KeysUnavailable {
        try (var calls = cognito.forAdmin(Requests.requestId(request))) {
            var now = sessions.current(request) instanceof SignedIn caller
                    ? sessions.refresh(request, response, caller, calls) : Optional.<Account>empty();
            if (now.isEmpty()) {
                cookies.clear(response);
                return ApiErrors.body(HttpStatus.UNAUTHORIZED, "authentication required");
            }
            if (now.get().role() != Role.ADMIN) {
                return ApiErrors.body(HttpStatus.FORBIDDEN, "not allowed");
            }
            return write.with(calls, new People(calls, admin.org()));
        }
    }

    private static String tidy(String typed) {
        return typed.strip().toLowerCase(Locale.ROOT);
    }

    private static void log(HttpServletRequest request, String target, String field, Object value) {
        var fields = new LinkedHashMap<String, Object>();
        fields.put("target_user_sub", target);
        if (field != null) {
            fields.put(field, value);
        }
        Requests.logFields(request, fields);
    }
}
