package phishdet.account;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The signed-in person, as the verified access token names them (TokenVerifier) and nothing else: {@code sub} is
 * Cognito's id, {@code org} and {@code login} are the two halves of the user name anna@acme.
 */
public record Account(String sub, String org, String login, Role role) {

    /** The name in Cognito: anna@acme. */
    public String username() {
        return login + "@" + org;
    }

    /** The "user" object of the API's answers; its role is null only for a person with two role groups (People). */
    Map<String, Object> json() {
        var user = new LinkedHashMap<String, Object>();
        user.put("id", sub);
        user.put("login", login);
        user.put("organisation", org);
        user.put("role", role == null ? null : role.word());
        return user;
    }
}
