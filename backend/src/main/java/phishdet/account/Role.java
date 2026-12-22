package phishdet.account;

import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.stream.Stream;

/** What a person may do in their organisation; each role includes the ones before it (config/SecurityConfig). */
public enum Role {
    /** Scans, and sees their own scans. */
    EMPLOYEE,
    /** Also sees every scan of the organisation. */
    ANALYST,
    /** Also manages the organisation's accounts. */
    ADMIN;

    /** The role as Cognito's group names and the API write it: "analyst". */
    public String word() {
        return name().toLowerCase(Locale.ROOT);
    }

    public static Optional<Role> of(String word) {
        return Stream.of(values()).filter(role -> role.word().equals(word)).findFirst();
    }

    /** Spring Security's authorities: an admin holds all three. */
    public List<String> authorities() {
        return Stream.of(values()).filter(role -> role.compareTo(this) <= 0).map(role -> "ROLE_" + role.name()).toList();
    }
}
