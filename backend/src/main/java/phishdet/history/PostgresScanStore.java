package phishdet.history;

import java.sql.Connection;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

import javax.sql.DataSource;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DataSourceUtils;
import org.springframework.transaction.support.TransactionTemplate;

import phishdet.account.Account;
import phishdet.account.Role;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * History in the {@code scans} table: the only class with SQL for it.
 * <ul>
 * <li>Organisations are kept apart twice: every statement names {@code org}, and the policy of
 * V5__scans_by_organisation.sql shows this login only the rows of the organisation set by {@link #inOrg}.</li>
 * <li>The flags query repeats the predicate of the partial index {@code scans_org_flags} as literals, so the planner
 * can use it.</li>
 * <li>{@code trusted} is a generated column (V4__lookalike_flags_only.sql), so no copy of the poisoning rule is needed
 * here.</li>
 * </ul>
 * The API's login (phishdet_app) may only SELECT and INSERT here (V3__app_role.sql).
 */
public final class PostgresScanStore implements ScanStore {

    static final String TRUSTED_FLAGS_SQL = "SELECT email_sha256 FROM scans WHERE org = ? AND sender_domain = ?"
            + " AND verdict = 'phishing' AND trusted AND email_sha256 <> ? ORDER BY email_sha256 LIMIT ?";
    private static final String LATEST = "SELECT scanned_at, email_sha256, sender_domain, verdict, score, signals, login FROM scans";
    static final String LATEST_OF_ORG_SQL = LATEST + " WHERE org = ? ORDER BY id DESC LIMIT ?";
    static final String LATEST_OF_LOGIN_SQL = LATEST + " WHERE org = ? AND login = ? ORDER BY id DESC LIMIT ?";
    static final String INSERT_SQL = "INSERT INTO scans (org, login, email_sha256, sender_domain, verdict, score, signals)"
            + " VALUES (?, ?, ?, ?, ?, ?, CAST(? AS jsonb))";

    private static final JsonMapper JSON = JsonMapper.shared();

    private final DataSource pool;
    private final JdbcClient jdbc;
    private final TransactionTemplate transaction;

    public PostgresScanStore(DataSource pool) {
        this.pool = pool;
        this.jdbc = JdbcClient.create(pool);
        this.transaction = new TransactionTemplate(new DataSourceTransactionManager(pool));
    }

    /** The rows of one organisation. Without this setting the policy of V5 refuses every statement on scans. */
    private <T> T inOrg(String org, Supplier<T> work) {
        return transaction.execute(status -> {
            // true: the setting ends with the transaction, so the connection's next user never inherits it.
            jdbc.sql("SELECT set_config('app.org', ?, true)").param(org).query(String.class).single();
            return work.get();
        });
    }

    @Override
    public List<String> trustedFlagShas(Account person, String senderDomain, String excludeSha256, int limit) {
        return inOrg(person.org(), () -> jdbc.sql(TRUSTED_FLAGS_SQL)
                .params(person.org(), senderDomain, excludeSha256, limit).query(String.class).list());
    }

    @Override
    public void insert(Account person, ScanRow row) {
        inOrg(person.org(), () -> jdbc.sql(INSERT_SQL).params(person.org(), person.login(), row.emailSha256(),
                row.senderDomain(), row.verdict(), row.score(), signalsJson(row.signals())).update());
    }

    @Override
    public List<StoredScan> latest(Account person, int limit) {
        return inOrg(person.org(), () -> {
            var query = person.role() == Role.EMPLOYEE
                    ? jdbc.sql(LATEST_OF_LOGIN_SQL).params(person.org(), person.login(), limit)
                    : jdbc.sql(LATEST_OF_ORG_SQL).params(person.org(), limit);
            return query.query((rs, n) -> new StoredScan(
                    rs.getObject("scanned_at", OffsetDateTime.class).withOffsetSameInstant(ZoneOffset.UTC),
                    rs.getString("email_sha256"),
                    rs.getString("sender_domain"),
                    rs.getString("verdict"),
                    rs.getInt("score"),
                    signalIds(rs.getString("signals")),
                    rs.getString("login"))).list();
        });
    }

    /** Holds them all until the last one is open; otherwise the pool would give out the same one again and again. */
    @Override
    public void openConnections(int count) {
        var open = new ArrayList<Connection>();
        try {
            for (int i = 0; i < count; i++) {
                open.add(DataSourceUtils.getConnection(pool));
            }
        } finally {
            open.forEach(connection -> DataSourceUtils.releaseConnection(connection, pool));
        }
    }

    /** The signals as JSON, keys in the order Python's json.dumps writes them ({"id": ..., "weight": ...}). */
    private static String signalsJson(List<Signal> signals) {
        var array = JSON.createArrayNode();
        for (var signal : signals) {
            array.addObject().put("id", signal.id()).put("weight", signal.weight());
        }
        return JSON.writeValueAsString(array);
    }

    private static List<String> signalIds(String json) {
        var ids = new ArrayList<String>();
        for (JsonNode signal : JSON.readTree(json)) {
            ids.add(signal.path("id").asString());
        }
        return ids;
    }
}
