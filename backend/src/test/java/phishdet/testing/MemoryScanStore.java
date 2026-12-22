package phishdet.testing;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Predicate;

import phishdet.account.Account;
import phishdet.account.Role;
import phishdet.history.ScanStore;

/**
 * The scan store without a database, for unit tests: the same rows per organisation and person, the same cap and the
 * same poisoning rule, which PostgreSQL computes in V4__lookalike_flags_only.sql.
 */
public final class MemoryScanStore implements ScanStore {

    private static final int FLAG_SCORE = 50; // phishing_detector/checks/history.py

    private record Entry(Account person, ScanRow row, StoredScan scan) {
    }

    private final List<Entry> rows = new ArrayList<>();

    @Override
    public synchronized void insert(Account person, ScanRow row) {
        var now = OffsetDateTime.ofInstant(Instant.now().truncatedTo(ChronoUnit.MICROS), ZoneOffset.UTC); // as PostgreSQL
        rows.add(new Entry(person, row, new StoredScan(now, row.emailSha256(), row.senderDomain(), row.verdict(),
                row.score(), row.signals().stream().map(Signal::id).toList(), person.login())));
    }

    @Override
    public synchronized List<String> trustedFlagShas(Account person, String senderDomain, String excludeSha256, int limit) {
        return newest(person, limit, entry -> Objects.equals(entry.row().senderDomain(), senderDomain)
                && !entry.row().emailSha256().equals(excludeSha256) && isTrustedFlag(entry.scan()))
                .stream().map(StoredScan::emailSha256).toList();
    }

    private static boolean isTrustedFlag(StoredScan scan) {
        return scan.verdict().equals("phishing") && scan.score() >= FLAG_SCORE
                && scan.signalIds().contains("sender.lookalike_domain") && !scan.signalIds().contains("history.domain_flagged");
    }

    @Override
    public synchronized List<StoredScan> latest(Account person, int limit) {
        return newest(person, limit, entry -> person.role() != Role.EMPLOYEE || entry.person().login().equals(person.login()));
    }

    private List<StoredScan> newest(Account person, int limit, Predicate<Entry> fits) {
        return rows.reversed().stream().filter(entry -> entry.person().org().equals(person.org())).filter(fits)
                .limit(limit).map(Entry::scan).toList();
    }
}
