package phishdet.history;

import java.time.OffsetDateTime;
import java.util.List;

/**
 * The scan history (webapp/storage.py): PostgreSQL in compose and AWS, or memory when DB_HOST isn't set. It keeps only
 * the time, the email's SHA-256, the sender domain, the verdict, the score and the signal ids with weights; never
 * addresses, the subject, the body or evidence.
 */
public interface ScanStore extends AutoCloseable {

    /** How many earlier trusted flags one history check reads (webapp/storage.py FLAG_SHAS). */
    int FLAG_SHAS = 5;

    /**
     * SHA-256s of up to {@code limit} earlier phishing scans from this domain that carry a trusted signal, other than
     * {@code excludeSha256}; one per row, so an email scanned twice can repeat.
     */
    List<String> trustedFlagShas(String senderDomain, String excludeSha256, int limit);

    /** Records one scan; returns its {@code trusted} value (the poisoning rule, computed by the store). */
    boolean insert(ScanRow row);

    /** The latest scans, newest first. */
    List<StoredScan> latest(int limit);

    @Override
    default void close() {
    }

    /**
     * webapp/storage.py is_trusted_flag, the poisoning rule both stores and ReputationHistory use: a phishing row with a
     * sender domain and a trusted signal counts against that domain.
     */
    static boolean isTrustedFlag(String verdict, String senderDomain, boolean trusted) {
        return "phishing".equals(verdict) && senderDomain != null && !senderDomain.isEmpty() && trusted;
    }

    record Signal(String id, int weight) {
    }

    /** One scan as it is stored (webapp/storage.py scan_row). */
    record ScanRow(String emailSha256, String senderDomain, String verdict, int score, List<Signal> signals) {
        public ScanRow {
            signals = List.copyOf(signals);
        }
    }

    record StoredScan(long id, OffsetDateTime scannedAt, String emailSha256, String senderDomain, String verdict,
            int score, List<String> signalIds) {
        public StoredScan {
            signalIds = List.copyOf(signalIds);
        }
    }
}
