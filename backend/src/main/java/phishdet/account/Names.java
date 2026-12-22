package phishdet.account;

import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * The names Cognito holds: a person is {@code anna@acme}, a role is the group {@code acme:analyst}. Neither half can
 * hold '@' or ':', so a name built from two valid halves can never name another organisation.
 */
public final class Names {

    private static final Pattern LOGIN = Pattern.compile("[a-z0-9][a-z0-9._-]{0,31}");
    private static final Pattern ORG = Pattern.compile("[a-z0-9][a-z0-9-]{0,31}"); // as the domain org_name in PostgreSQL

    private Names() {
    }

    /** A person's name in its two halves, both valid. */
    public record Person(String login, String org) {
        @Override
        public String toString() {
            return login + "@" + org;
        }
    }

    /** A role in an organisation, as a group name says it. */
    public record RoleGroup(String org, Role role) {
    }

    public static boolean isLogin(String text) {
        return LOGIN.matcher(text).matches();
    }

    public static boolean isOrg(String text) {
        return ORG.matcher(text).matches();
    }

    /** A name as a person types it: spaces around it and capitals don't matter. */
    public static Optional<Person> typed(String text) {
        return exact(text.strip().toLowerCase(Locale.ROOT)); // lower-cased here: the local stand-in tells ANNA from anna
    }

    /** A name as Cognito writes it in a token: only the exact form. */
    public static Optional<Person> exact(String text) {
        var halves = text.split("@", -1);
        return halves.length == 2 && isLogin(halves[0]) && isOrg(halves[1])
                ? Optional.of(new Person(halves[0], halves[1])) : Optional.empty();
    }

    public static String group(String org, Role role) {
        return org + ":" + role.word();
    }

    /** The role a group stands for; empty for any other group. */
    public static Optional<RoleGroup> roleGroup(String group) {
        var halves = group.split(":", -1);
        return halves.length == 2 && isOrg(halves[0])
                ? Role.of(halves[1]).map(role -> new RoleGroup(halves[0], role)) : Optional.empty();
    }
}
