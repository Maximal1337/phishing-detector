package phishdet.config;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/** The pgJDBC URL from DB_HOST, DB_PORT and DB_NAME; user, password and options are passed separately, never in it. */
public final class JdbcUrls {

    private JdbcUrls() {
    }

    public static String postgres(String host, String port, String database) {
        if (host.isEmpty() || host.chars().anyMatch(c -> "/?#@ ".indexOf(c) >= 0)) {
            throw new IllegalArgumentException("DB_HOST must be a host name or address");
        }
        if (!port.matches("[0-9]{1,5}")) {
            throw new IllegalArgumentException("DB_PORT must be a port number");
        }
        var hostPart = host.contains(":") && !host.startsWith("[") ? "[" + host + "]" : host; // an IPv6 address
        return "jdbc:postgresql://" + hostPart + ":" + port + "/" + URLEncoder.encode(database, StandardCharsets.UTF_8);
    }

    /**
     * How a connection uses TLS, for the API and the migrate job alike: DB_SSLMODE ("prefer" is libpq's default) and, for
     * verify-ca and verify-full, the file with the certificates of the database's authority (StartupGuard has read it).
     */
    public static Map<String, String> tls(Env env) {
        var options = new HashMap<>(Map.of("sslmode", env.get("DB_SSLMODE", "prefer")));
        if (env.isSet("DB_SSLROOTCERT")) {
            options.put("sslrootcert", env.get("DB_SSLROOTCERT", ""));
        }
        return options;
    }
}
