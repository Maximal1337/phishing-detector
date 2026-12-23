package phishdet.account;

import java.util.Comparator;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

/** The people of one organisation: the members of its three groups, read from Cognito for one request. */
final class People {

    /** At most so many analysts and employees are listed; the admins always all. */
    static final int MAX_LISTED = 1_000;
    /** The admins first: they are never cut off. */
    private static final List<Role> ORDER = List.of(Role.ADMIN, Role.ANALYST, Role.EMPLOYEE);

    /** One person; {@code roles} has two for somebody whose change of role broke off, and that is nobody's role. */
    record Person(String id, String login, boolean disabled, boolean mustChangePassword, Set<Role> roles) {

        Role role() {
            return roles.size() == 1 ? roles.iterator().next() : null;
        }

        /** A row of the list. */
        Map<String, Object> json() {
            var json = new LinkedHashMap<String, Object>();
            json.put("id", id);
            json.put("login", login);
            json.put("role", role() == null ? null : role().word());
            json.put("disabled", disabled);
            json.put("must_change_password", mustChangePassword);
            return json;
        }
    }

    /** The people read, and whether there are more. */
    record Listed(Map<String, Person> byId, boolean truncated) {

        Optional<Person> byId(String id) {
            return Optional.ofNullable(byId.get(id));
        }

        Stream<Person> sorted() {
            return byId.values().stream().sorted(Comparator.comparing(Person::login));
        }
    }

    private final Cognito.Calls calls;
    private final String org;

    People(Cognito.Calls calls, String org) {
        this.calls = calls;
        this.org = org;
    }

    /** Everybody, with at most {@code max} analysts and employees. */
    Listed read(int max) {
        var people = new LinkedHashMap<String, Person>();
        int others = 0;
        for (var role : ORDER) {
            String next = null;
            do {
                var page = calls.members(Names.group(org, role), next);
                for (var member : page.members()) {
                    var name = Names.exact(member.username());
                    if (name.isEmpty() || !name.get().org().equals(org) || member.sub() == null) {
                        continue; // nobody of ours belongs in this group
                    }
                    if (role != Role.ADMIN && ++others > max) {
                        return new Listed(people, true);
                    }
                    people.computeIfAbsent(member.sub(), id -> new Person(id, name.get().login(), !member.enabled(),
                            member.mustChangePassword(), EnumSet.noneOf(Role.class))).roles().add(role);
                }
                next = page.next();
            } while (next != null);
        }
        return new Listed(people, false);
    }

    /** Whether this name has a role here; one without any is what a broken create leaves behind. */
    boolean has(String username) {
        return calls.groupsOf(username).stream().map(Names::roleGroup).flatMap(Optional::stream)
                .anyMatch(group -> group.org().equals(org));
    }

    /** The id of somebody who has just got this role; null while Cognito's list doesn't show it yet. */
    String idOf(String username, Role role) {
        String next = null;
        do {
            var page = calls.members(Names.group(org, role), next);
            for (var member : page.members()) {
                if (member.username().equals(username)) {
                    return member.sub();
                }
            }
            next = page.next();
        } while (next != null);
        return null;
    }
}
