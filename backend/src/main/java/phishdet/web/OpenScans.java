package phishdet.web;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * The scans that each person has open on this instance, from before the body is read until the answer is ready: at most 16,
 * and only one of them reads its body at a time. Each may hold 1 MiB for as long as its bytes keep coming, and a form made
 * of the smallest parts costs a second of half a processor. So one account can't fill the memory, and its costly forms
 * come one after the other. It can still keep the processor busy with many requests, and several accounts can do more.
 */
final class OpenScans {

    static final int OF_ONE_PERSON = 16;

    /** How long a scan waits for its turn to read. Clients that fall silent keep a turn for up to 30 s each. */
    volatile Duration patience = Duration.ofSeconds(10); // a test shortens it

    private static final class Person {
        private int scans;
        private final Semaphore reading = new Semaphore(1, true);
    }

    /** Only people with an open scan are in it. */
    private final Map<String, Person> people = new HashMap<>();

    /** Takes a place, or returns null at once when this person has them all. */
    synchronized Place enter(String name) {
        var person = people.computeIfAbsent(name, first -> new Person());
        if (person.scans == OF_ONE_PERSON) {
            return null;
        }
        person.scans++;
        return new Place(name, person);
    }

    /** How many each person has open now, for the tests. */
    synchronized Map<String, Integer> counts() {
        var counts = new TreeMap<String, Integer>();
        people.forEach((name, person) -> counts.put(name, person.scans));
        return counts;
    }

    /** One open scan. */
    final class Place implements AutoCloseable {

        private final String name;
        private final Person person;

        private Place(String name, Person person) {
            this.name = name;
            this.person = person;
        }

        /** Waits until the person's scans that came before have read their bodies; false when that takes too long. */
        boolean startReading() {
            try {
                return person.reading.tryAcquire(patience.toMillis(), TimeUnit.MILLISECONDS);
            } catch (InterruptedException stopping) {
                Thread.currentThread().interrupt();
                return false;
            }
        }

        void endReading() {
            person.reading.release();
        }

        @Override
        public void close() {
            synchronized (OpenScans.this) {
                if (--person.scans == 0) {
                    people.remove(name);
                }
            }
        }
    }
}
