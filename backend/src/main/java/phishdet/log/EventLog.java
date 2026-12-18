package phishdet.log;

import java.io.PrintStream;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import tools.jackson.databind.json.JsonMapper;

/**
 * The app's events as JSON lines on stdout, one whole line per write (a port of webapp/__init__.py:log_event). The
 * CloudWatch metric filters and saved queries match on {@code event} and {@code path}; {@code ts} and {@code level} are
 * added on every line (difference 12).
 *
 * <p>Callers pass ids, counts, statuses and class names only, never email content, addresses or database hosts.
 */
public final class EventLog {

    private static final String INFO = "INFO";
    private static final String WARN = "WARN";
    private static final String ERROR = "ERROR";

    private static final JsonMapper JSON = JsonMapper.shared();
    private static final Object LOCK = new Object();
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

    private static void toStdout(String json) {
        PrintStream out = System.out;
        synchronized (LOCK) {
            out.print(json + "\n");
            out.flush();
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
