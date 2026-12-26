package phishdet.history;

import java.time.OffsetDateTime;
import java.util.List;

import phishdet.account.Account;

/**
 * The scan history in PostgreSQL. It keeps only the time, the email's SHA-256, the sender domain, the verdict, the
 * score, the signal ids with weights, and whose scan it was (organisation and login); never addresses, the subject, the
 * body or evidence.
 *
 * <p>Every method takes the signed-in person and touches only the rows of that person's organisation.
 */
public interface ScanStore {

    /** How many earlier trusted flags one history check reads. */
    int FLAG_SHAS = 5;

    /**
     * SHA-256s of up to {@code limit} earlier scans of the person's organisation that flag this domain (the poisoning
     * rule), other than {@code excludeSha256}; one per row, so an email scanned twice can repeat.
     */
    List<String> trustedFlagShas(Account person, String senderDomain, String excludeSha256, int limit);

    /** Records one scan as the person's. */
    void insert(Account person, ScanRow row);

    /** The latest scans the person may see, newest first: an employee's own, the whole organisation's for the others. */
    List<StoredScan> latest(Account person, int limit);

    /** Opens this many connections before people come, for a store that has some. Gives up at the first that fails. */
    default void openConnections(int count) {
    }

    record Signal(String id, int weight) {
    }

    /** One scan as it is stored. */
    record ScanRow(String emailSha256, String senderDomain, String verdict, int score, List<Signal> signals) {
        public ScanRow {
            signals = List.copyOf(signals);
        }
    }

    record StoredScan(OffsetDateTime scannedAt, String emailSha256, String senderDomain, String verdict, int score,
            List<String> signalIds, String scannedBy) {
        public StoredScan {
            signalIds = List.copyOf(signalIds);
        }
    }
}
