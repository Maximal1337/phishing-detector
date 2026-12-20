package phishdet.history;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * History in a list: local runs without a database (lost on restart) and the unit tests' fake. A port of
 * webapp/storage.py MemoryHistory, with the same cap and the same poisoning rule.
 *
 * <p>The trusted signal ids come from the detector ({@code /internal/v1/version}). The rest of the poisoning rule (the
 * score and the history's own signal) is repeated here: its only copy in Java, for runs without a database. With one,
 * PostgreSQL computes the rule (V4__lookalike_flags_only.sql).
 */
public final class MemoryScanStore implements ScanStore {

    private static final int FLAG_SCORE = 50; // phishing_detector/checks/history.py

    private final Supplier<? extends Collection<String>> trustedSignals;
    private final List<Entry> rows = new ArrayList<>();

    public MemoryScanStore(Supplier<? extends Collection<String>> trustedSignals) {
        this.trustedSignals = trustedSignals;
    }

    private record Entry(StoredScan scan, List<Signal> signals, boolean trusted) {
    }

    @Override
    public boolean insert(ScanRow row) {
        var ids = row.signals().stream().map(Signal::id).toList();
        // Outside the lock: after a rules version change this asks the detector, and no other scan should wait for it.
        boolean trusted = trustedSignals.get().stream().anyMatch(ids::contains) && row.score() >= FLAG_SCORE
                && !ids.contains("history.domain_flagged");
        synchronized (this) {
            // Python's datetime.now(timezone.utc): microseconds, UTC.
            var now = OffsetDateTime.ofInstant(Instant.now().truncatedTo(ChronoUnit.MICROS), ZoneOffset.UTC);
            rows.add(new Entry(new StoredScan(rows.size() + 1, now, row.emailSha256(), row.senderDomain(), row.verdict(),
                    row.score(), ids), row.signals(), trusted));
        }
        return trusted;
    }

    @Override
    public synchronized List<String> trustedFlagShas(String senderDomain, String excludeSha256, int limit) {
        var shas = new ArrayList<String>();
        for (int i = rows.size() - 1; i >= 0 && shas.size() < limit; i--) { // newest first, as reversed() does
            var entry = rows.get(i);
            var scan = entry.scan();
            if (Objects.equals(scan.senderDomain(), senderDomain) && !scan.emailSha256().equals(excludeSha256)
                    && ScanStore.isTrustedFlag(scan.verdict(), scan.senderDomain(), entry.trusted())) {
                shas.add(scan.emailSha256());
            }
        }
        return shas;
    }

    @Override
    public synchronized List<StoredScan> latest(int limit) {
        var latest = new ArrayList<StoredScan>();
        for (int i = rows.size() - 1; i >= 0 && latest.size() < limit; i--) {
            latest.add(rows.get(i).scan());
        }
        return latest;
    }
}
