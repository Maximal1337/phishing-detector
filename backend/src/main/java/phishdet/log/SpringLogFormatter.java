package phishdet.log;

import java.util.LinkedHashMap;

import org.springframework.boot.logging.structured.StructuredLogFormatter;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.spi.ILoggingEvent;
import tools.jackson.databind.json.JsonMapper;

/**
 * The framework's own log lines (Spring, Tomcat, Flyway, Hikari, Jedis) as JSON lines with {@code event: spring}, set in
 * application.yml under logging.structured.format.console.
 *
 * <p>INFO and below keep their message. WARN and ERROR keep only the class name of the error, never the message or a
 * stack trace: driver and pool messages can hold the database host, and an exception message can hold input. The class
 * name is the simple one, without the package, as in the app's own events (EventLog.errorName).
 */
public final class SpringLogFormatter implements StructuredLogFormatter<ILoggingEvent> {

    private static final JsonMapper JSON = JsonMapper.shared();

    @Override
    public String format(ILoggingEvent event) {
        var line = new LinkedHashMap<String, Object>();
        line.put("event", "spring");
        line.put("ts", event.getInstant().toString());
        line.put("level", event.getLevel().toString());
        line.put("logger", event.getLoggerName());
        if (event.getLevel().isGreaterOrEqual(Level.WARN)) {
            var error = event.getThrowableProxy();
            if (error != null) {
                var name = error.getClassName();
                // the simple name, as EventLog.errorName gives it: Outer$Inner becomes Inner
                line.put("error", name.substring(Math.max(name.lastIndexOf('.'), name.lastIndexOf('$')) + 1));
            }
        } else {
            line.put("message", event.getFormattedMessage());
        }
        return JSON.writeValueAsString(line) + "\n";
    }
}
