package phishdet;

import java.util.Arrays;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration;
import org.springframework.boot.jdbc.autoconfigure.DataSourceInitializationAutoConfiguration;
import org.springframework.boot.jdbc.autoconfigure.DataSourceTransactionManagerAutoConfiguration;
import org.springframework.boot.jdbc.autoconfigure.JdbcClientAutoConfiguration;
import org.springframework.boot.jdbc.autoconfigure.JdbcTemplateAutoConfiguration;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;
import org.springframework.boot.servlet.autoconfigure.HttpEncodingAutoConfiguration;
import org.springframework.boot.transaction.autoconfigure.TransactionAutoConfiguration;
import org.springframework.context.ConfigurableApplicationContext;

import phishdet.StartupGuard.Job;
import phishdet.config.Env;
import phishdet.log.EventLog;

/**
 * The triage API: the scan, history and version endpoints and the UI, with the Python detector as an internal service.
 *
 * <p>Three ways to start the same image: without arguments it serves the API on port 8000; with
 * {@code --spring.profiles.active=migrate} it runs the Flyway migrations as the schema owner, sets the API's database
 * login and exits; with {@code --spring.profiles.active=first-admin} it makes an organisation and its first admin in
 * Cognito and exits.
 *
 * <p>The database, the transaction manager and the users are wired by hand (config/), so the auto-configurations that
 * would otherwise create them are excluded.
 */
@SpringBootApplication(exclude = {
        DataSourceAutoConfiguration.class, // the pool is config/AppConfig's
        DataSourceInitializationAutoConfiguration.class, // the schema is Flyway's, run by the migrate job only
        DataSourceTransactionManagerAutoConfiguration.class, // PostgresScanStore has its own; no @Transactional
        JdbcClientAutoConfiguration.class,
        JdbcTemplateAutoConfiguration.class,
        TransactionAutoConfiguration.class,
        UserDetailsServiceAutoConfiguration.class, // no generated user: people sign in at Cognito
        HttpEncodingAutoConfiguration.class, // no filter for the encoding: forms and JSON are read as UTF-8 anyway
})
public class PhishdetApplication {

    public static void main(String[] args) {
        var arguments = Arrays.asList(args);
        var job = arguments.contains("--spring.profiles.active=migrate") ? Job.MIGRATE
                : arguments.contains("--spring.profiles.active=first-admin") ? Job.FIRST_ADMIN : Job.API;
        var refusal = StartupGuard.refusal(Env.system(), job);
        if (refusal.isPresent()) {
            EventLog.error("startup_refused", "reason", refusal.get());
            System.exit(1);
            return;
        }
        ConfigurableApplicationContext context;
        try {
            context = SpringApplication.run(PhishdetApplication.class, args);
        } catch (RuntimeException failed) {
            // Spring has logged the failure (class name only, SpringLogFormatter). Exit here, so the JVM never prints
            // the exception's message or stack trace, which could name the database host.
            EventLog.error("startup_failed", "error", EventLog.errorName(failed));
            System.exit(1);
            return;
        }
        if (job != Job.API) {
            System.exit(SpringApplication.exit(context)); // a one-shot job is done and has logged its result
        }
    }
}
