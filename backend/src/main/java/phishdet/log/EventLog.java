package phishdet.log;

import java.io.PrintStream;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

import tools.jackson.databind.json.JsonMapper;

/**
 * The app's events as JSON lines on stdout, one whole line per write. The CloudWatch metric filters and saved queries
 * match on {@code event} and {@code path}; {@code ts} and {@code level} are added on every line.
 *
 * <p>Callers pass ids, counts, statuses and class names only, never email content, addresses or database hosts.
 */
public final class EventLog {

    private static final String INFO = "INFO";
    private static final String WARN = "WARN";
    private static final String ERROR = "ERROR";

    private static final JsonMapper JSON = JsonMapper.shared();
    private static final Queue<String> LINES = new ConcurrentLinkedQueue<>();
    private static final ReentrantLock WRITING = new ReentrantLock();
    private static volatile Consumer<String> sink = EventLog::toStdout;

    private EventLog() {
    }

    public static void info(String event, Object... fields) {
        write(INFO, event, fields);
    }

    public static void warn(String event, Object... fields) {
        write(WARN, event, fields);
    }

    public static void error(String event, Object... fields) {
        write(ERROR, event, fields);
    }

    /** One line: {@code fields} are name, value pairs, written in that order after event, ts and level. */
    private static void write(String level, String event, Object... fields) {
        if (fields.length % 2 != 0) {
            throw new IllegalArgumentException("fields come in name, value pairs");
        }
        var line = new LinkedHashMap<String, Object>();
        line.put("event", event);
        line.put("ts", Instant.now().toString());
        line.put("level", level);
        for (int i = 0; i < fields.length; i += 2) {
            line.put((String) fields[i], fields[i + 1]);
        }
        sink.accept(JSON.writeValueAsString(line));
    }

    /** The class name of an error, as Python's type(exc).__name__ gives it: never its message. */
    public static String errorName(Throwable error) {
        return error.getClass().getSimpleName();
    }

    /** The class name of what lies at the bottom of an error, or null when nothing does: what a failed call waited for. */
    public static String causeName(Throwable error) {
        var cause = error;
        for (int i = 0; i < 20 && cause.getCause() != null; i++) { // a chain may close into a ring
            cause = cause.getCause();
        }
        return cause == error ? null : errorName(cause);
    }

    /**
     * No thread waits for another's line: the one that writes takes the lines that came meanwhile along. With a plain lock
     * hundreds of requests stood in line for it under load, because a virtual thread that gets a lock must still wait for
     * its turn on the processor. If stdout itself is stuck, the lines wait in memory without a limit, and the API works on.
     */
    private static void toStdout(String json) {
        LINES.add(json + "\n");
        while (!LINES.isEmpty() && WRITING.tryLock()) { // looks again, for a line that came just before the unlock
            try {
                PrintStream out = System.out;
                for (String line = LINES.poll(); line != null; line = LINES.poll()) {
                    out.print(line);
                }
                out.flush();
            } finally {
                WRITING.unlock();
            }
        }
    }

    /** Collects the lines written while it is open (tests): the lines don't reach stdout meanwhile. */
    public static Capture capture() {
        return new Capture();
    }

    public static final class Capture implements AutoCloseable {
        private final List<Map<String, Object>> lines = new ArrayList<>();
        private final Consumer<String> previous;

        private Capture() {
            previous = sink;
            sink = this::add;
        }

        private void add(String json) {
            @SuppressWarnings("unchecked")
            Map<String, Object> parsed = JSON.readValue(json, Map.class);
            synchronized (lines) {
                lines.add(parsed);
            }
        }

        public List<Map<String, Object>> lines() {
            synchronized (lines) {
                return List.copyOf(lines);
            }
        }

        public List<Map<String, Object>> events(String event) {
            return lines().stream().filter(l -> event.equals(l.get("event"))).toList();
        }

        @Override
        public void close() {
            sink = previous;
        }
    }
}
