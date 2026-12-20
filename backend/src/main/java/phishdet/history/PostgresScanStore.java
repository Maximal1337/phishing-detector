package phishdet.history;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import org.springframework.jdbc.core.simple.JdbcClient;

import com.zaxxer.hikari.HikariDataSource;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * History in the {@code scans} table, through JdbcClient. The statements are webapp/storage.py's, word for word, with
 * {@code ?} placeholders:
 * <ul>
 * <li>the flags query repeats the partial index's predicate as literals, so the planner can use
 * {@code scans_trusted_flag_shas} also under generic plans (pgJDBC prepares on the server from the 5th execution);</li>
 * <li>{@code trusted} is a generated column (V4__lookalike_flags_only.sql): the insert never writes it and reads it
 * back, so no copy of the poisoning rule is needed here;</li>
 * <li>every statement autocommits; there is no transaction around a scan.</li>
 * </ul>
 * The API's login (phishdet_app) may only SELECT and INSERT here (V3__app_role.sql).
 */
public final class PostgresScanStore implements ScanStore {

    static final String TRUSTED_FLAGS_SQL = "SELECT email_sha256 FROM scans"
            + " WHERE sender_domain = ? AND verdict = 'phishing' AND trusted AND email_sha256 <> ? ORDER BY email_sha256 LIMIT ?";
    static final String LATEST_SQL = "SELECT id, scanned_at, email_sha256, sender_domain, verdict, score, signals"
            + " FROM scans ORDER BY id DESC LIMIT ?";
    static final String INSERT_SQL = "INSERT INTO scans (email_sha256, sender_domain, verdict, score, signals)"
            + " VALUES (?, ?, ?, ?, CAST(? AS jsonb)) RETURNING trusted";

    private static final JsonMapper JSON = JsonMapper.shared();

    private final JdbcClient jdbc;
    private final HikariDataSource pool;

    /** The store owns {@code pool} (built in config/AppConfig.scanStore) and closes it with itself. */
    public PostgresScanStore(HikariDataSource pool) {
        this.jdbc = JdbcClient.create(pool);
        this.pool = pool;
    }

    @Override
    public List<String> trustedFlagShas(String senderDomain, String excludeSha256, int limit) {
        return jdbc.sql(TRUSTED_FLAGS_SQL).params(senderDomain, excludeSha256, limit).query(String.class).list();
    }

    @Override
    public boolean insert(ScanRow row) {
        Boolean trusted = jdbc.sql(INSERT_SQL)
                .params(row.emailSha256(), row.senderDomain(), row.verdict(), row.score(), signalsJson(row.signals()))
                .query(Boolean.class)
                .single();
        return Boolean.TRUE.equals(trusted);
    }

    @Override
    public List<StoredScan> latest(int limit) {
        return jdbc.sql(LATEST_SQL).param(limit).query((rs, n) -> new StoredScan(
                rs.getLong("id"),
                rs.getObject("scanned_at", OffsetDateTime.class).withOffsetSameInstant(ZoneOffset.UTC),
                rs.getString("email_sha256"),
                rs.getString("sender_domain"),
                rs.getString("verdict"),
                rs.getInt("score"),
                signalIds(rs.getString("signals")))).list();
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

    @Override
    public void close() {
        pool.close();
    }
}
