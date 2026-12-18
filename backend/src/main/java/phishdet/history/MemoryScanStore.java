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
 * webapp/storage.py MemoryHistory (:89-108), with the same cap and the same poisoning rule.
 *
 * <p>The trusted signal ids come from the detector ({@code /internal/v1/version}), so Python stays their only source.
 */
public final class MemoryScanStore implements ScanStore {

    private final Supplier<? extends Collection<String>> trustedSignals;
    private final List<Entry> rows = new ArrayList<>();

    public MemoryScanStore(Supplier<? extends Collection<String>> trustedSignals) {
        this.trustedSignals = trustedSignals;
    }

    private record Entry(StoredScan scan, List<Signal> signals, boolean trusted) {
    }

    @Override
    public synchronized boolean insert(ScanRow row) {
        var ids = row.signals().stream().map(Signal::id).toList();
        boolean trusted = trustedSignals.get().stream().anyMatch(ids::contains);
        // Python's datetime.now(timezone.utc): microseconds, UTC.
        var now = OffsetDateTime.ofInstant(Instant.now().truncatedTo(ChronoUnit.MICROS), ZoneOffset.UTC);
        rows.add(new Entry(new StoredScan(rows.size() + 1, now, row.emailSha256(), row.senderDomain(), row.verdict(),
                row.score(), ids), row.signals(), trusted));
        return trusted;
    }

    @Override
    public synchronized List<String> trustedFlagShas(String senderDomain, String excludeSha256, int limit) {
        var shas = new ArrayList<String>();
        for (int i = rows.size() - 1; i >= 0 && shas.size() < limit; i--) { // newest first, as reversed() does
            var entry = rows.get(i);
            var scan = entry.scan();
            if (Objects.equals(scan.senderDomain(), senderDomain) && !scan.emailSha256().equals(excludeSha256)
                    && isTrustedFlag(scan.verdict(), scan.senderDomain(), entry.trusted())) {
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

    /** webapp/storage.py is_trusted_flag: a row that counts against its sender domain. */
    public static boolean isTrustedFlag(String verdict, String senderDomain, boolean trusted) {
        return "phishing".equals(verdict) && senderDomain != null && !senderDomain.isEmpty() && trusted;
    }
}
