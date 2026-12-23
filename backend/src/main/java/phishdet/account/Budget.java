package phishdet.account;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * How many requests of one kind may talk to Cognito at once and, for sign-ins, how many may start in a second. It never
 * waits: a request without a place is refused at once, a sign-in with 429 and everything else with 503. So a slow Cognito
 * can hold only as many of Tomcat's threads as the budgets have places.
 */
final class Budget {

    private static final long SECOND = TimeUnit.SECONDS.toNanos(1);

    private final int places;
    private final int startsPerSecond;
    private final LongSupplier nanoTime;
    private final Deque<Long> starts = new ArrayDeque<>(); // of the last second, the oldest first
    private int taken;

    Budget(int places, int startsPerSecond, LongSupplier nanoTime) {
        this.places = places;
        this.startsPerSecond = startsPerSecond;
        this.nanoTime = nanoTime;
    }

    /** Takes a place, or returns false at once when there is none or too many have started within the last second. */
    synchronized boolean tryTake() {
        long now = nanoTime.getAsLong();
        while (!starts.isEmpty() && now - starts.peekFirst() >= SECOND) {
            starts.removeFirst();
        }
        if (taken == places || starts.size() == startsPerSecond) {
            return false;
        }
        taken++;
        starts.addLast(now);
        return true;
    }

    synchronized void giveBack() {
        taken--;
    }
}
