package phishdet.account;

/**
 * The signed-in person, as the verified access token names them (TokenVerifier) and nothing else: {@code sub} is
 * Cognito's id, {@code org} and {@code login} are the two halves of the user name anna@acme.
 */
public record Account(String sub, String org, String login, Role role) {
}
