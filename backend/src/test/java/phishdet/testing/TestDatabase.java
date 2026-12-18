package phishdet.testing;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import phishdet.config.Env;

/**
 * A throwaway database on compose's db-it, from TEST_DATABASE_URL (postgresql://owner:password@host:port/db), for one
 * integration test; dropped on close. The integration tests fail, never skip, when the variable is missing.
 */
public final class TestDatabase implements AutoCloseable {

    public static final String APP_USER = "phishdet_app";
    public static final String APP_PASSWORD = "it-only-app"; // a fixed placeholder for throwaway test data

    private static final URI URL = url();
    public final String name = "it_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);

    public TestDatabase() throws SQLException {
        try (var admin = connect(database(), user(), password()); var statement = admin.createStatement()) {
            statement.execute("CREATE DATABASE " + name);
        }
    }

    private static URI url() {
        var value = System.getenv("TEST_DATABASE_URL");
        if (value == null || value.isEmpty()) {
            throw new IllegalStateException("TEST_DATABASE_URL must be set for the integration tests (compose.test.yml java-tests)");
        }
        return URI.create(value);
    }

    public static String host() {
        return URL.getHost();
    }

    public static int port() {
        return URL.getPort() == -1 ? 5432 : URL.getPort();
    }

    private static String database() {
        return URL.getPath().substring(1);
    }

    private static String user() {
        return URLDecoder.decode(URL.getUserInfo().split(":", 2)[0], StandardCharsets.UTF_8);
    }

    private static String password() {
        return URLDecoder.decode(URL.getUserInfo().split(":", 2)[1], StandardCharsets.UTF_8);
    }

    private static Connection connect(String database, String user, String password) throws SQLException {
        return DriverManager.getConnection("jdbc:postgresql://" + host() + ":" + port() + "/" + database, user, password);
    }

    /** A connection as the owner (the migrate job's role). */
    public Connection owner() throws SQLException {
        return connect(name, user(), password());
    }

    /** As the owner over the simple query protocol: $1 placeholders stay text (EXPLAIN (GENERIC_PLAN) needs that). */
    public Connection ownerSimpleProtocol() throws SQLException {
        return DriverManager.getConnection("jdbc:postgresql://" + host() + ":" + port() + "/" + name + "?preferQueryMode=simple",
                user(), password());
    }

    /** A connection as the API's login, created here as db/init/10-app-login.sh does in compose. */
    public Connection app() throws SQLException {
        ensureAppLogin();
        return connect(name, APP_USER, APP_PASSWORD);
    }

    public void ensureAppLogin() throws SQLException {
        try (var owner = owner(); var statement = owner.createStatement()) {
            statement.execute("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'phishdet_app_rw') THEN"
                    + " CREATE ROLE phishdet_app_rw NOLOGIN; END IF; END $$");
            statement.execute("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'phishdet_app') THEN"
                    + " CREATE ROLE phishdet_app LOGIN PASSWORD '" + APP_PASSWORD + "' IN ROLE phishdet_app_rw; END IF; END $$");
        }
    }

    /** The environment of the migrate job (owner) and the API (app login) for this database. */
    public Env env() {
        var values = new HashMap<String, String>();
        values.put("DB_HOST", host());
        values.put("DB_PORT", String.valueOf(port()));
        values.put("DB_NAME", name);
        values.put("DB_SSLMODE", "disable");
        values.put("DB_MIGRATION_USER", user());
        values.put("DB_MIGRATION_PASSWORD", password());
        values.put("DB_USER", APP_USER);
        values.put("DB_PASSWORD", APP_PASSWORD);
        return new Env(values);
    }

    /** Runs statements as the owner, in autocommit. */
    public void execute(String... statements) throws SQLException {
        try (var owner = owner(); var statement = owner.createStatement()) {
            for (var sql : statements) {
                statement.execute(sql);
            }
        }
    }

    /** One column of a query's rows, as text. */
    public List<String> column(String sql) throws SQLException {
        var values = new ArrayList<String>();
        try (var owner = owner(); var statement = owner.createStatement(); var rows = statement.executeQuery(sql)) {
            while (rows.next()) {
                values.add(rows.getString(1));
            }
        }
        return values;
    }

    /** The scans table's columns, its generated expression and its indexes: what every migration path must end with. */
    public Map<String, Object> schema() throws SQLException {
        return Map.of(
                "columns", column("SELECT column_name || ' ' || data_type || ' ' || is_generated FROM information_schema.columns"
                        + " WHERE table_name = 'scans' AND table_schema = 'public' ORDER BY ordinal_position"),
                "trusted", column("SELECT generation_expression FROM information_schema.columns"
                        + " WHERE table_name = 'scans' AND column_name = 'trusted'"),
                "indexes", column("SELECT pg_get_indexdef(indexrelid) || ' valid=' || indisvalid FROM pg_index"
                        + " WHERE indrelid = 'public.scans'::regclass ORDER BY 1"));
    }

    @Override
    public void close() throws SQLException {
        try (var admin = connect(database(), user(), password()); var statement = admin.createStatement()) {
            statement.execute("DROP DATABASE IF EXISTS " + name + " WITH (FORCE)");
        }
    }
}
