package phishdet.account;

import java.time.Duration;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Lets nobody wait longer than {@code limit} for one call over the network. The HTTP clients' own timeouts don't promise
 * that: an answer that comes a byte at a time was seen to hold a caller for minutes. So the call runs on a thread of its
 * own, which is interrupted when the time is up. The thread is virtual because only then an interrupt closes its socket.
 */
public final class Deadline {

    private Deadline() {
    }

    /** {@code ended} runs exactly once, when the call has really ended, which can be after the caller has given up. */
    static <T> T call(Duration limit, Callable<T> call, Runnable ended)
            throws ExecutionException, TimeoutException, InterruptedException {
        return call(Thread.ofVirtual().factory(), limit, call, ended);
    }

    public static <T> T call(Duration limit, Callable<T> call) throws ExecutionException, TimeoutException, InterruptedException {
        return call(limit, call, () -> { });
    }

    static <T> T call(ThreadFactory threads, Duration limit, Callable<T> call, Runnable ended)
            throws ExecutionException, TimeoutException, InterruptedException {
        var task = new FutureTask<>(() -> {
            try {
                return call.call();
            } finally {
                ended.run(); // before the caller gets the result
            }
        });
        var thread = threads.newThread(task);
        try {
            thread.start();
        } catch (Throwable notStarted) {
            ended.run();
            throw notStarted;
        }
        try {
            return task.get(limit.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException | InterruptedException givenUp) {
            thread.interrupt();
            throw givenUp;
        }
    }
}
