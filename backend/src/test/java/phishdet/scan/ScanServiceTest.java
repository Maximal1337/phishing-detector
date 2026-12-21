package phishdet.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import phishdet.cache.Cache;
import phishdet.cache.NoCache;
import phishdet.detector.DetectorClient;
import phishdet.detector.DetectorException;
import phishdet.history.MemoryScanStore;
import phishdet.history.ScanStore;
import phishdet.log.EventLog;
import phishdet.testing.Emails;
import phishdet.testing.FakeDetector;
import phishdet.testing.Fakes.BrokenCache;
import phishdet.testing.Fakes.BrokenStore;
import phishdet.testing.Fakes.DictCache;
import phishdet.testing.Fakes.GarbageCache;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The scan pipeline against the fake detector, one test per behaviour of the submitted Flask app's own tests (each
 * test here has the name of the one it ports), plus the redo and failure rules of the detector's internal API.
 */
class ScanServiceTest {

    private FakeDetector detector;
    private EventLog.Capture log;

    @BeforeEach
    void start() throws Exception {
        detector = new FakeDetector();
        log = EventLog.capture();
    }

    @AfterEach
    void stop() {
        log.close();
        detector.close();
    }

    private ScanService service(ScanStore store, Cache cache) {
        return new ScanService(client(), store, cache);
    }

    private DetectorClient client() {
        return new DetectorClient(detector.url(), Duration.ofSeconds(2), Duration.ofSeconds(2));
    }

    private static MemoryScanStore memory() {
        return new MemoryScanStore(() -> FakeDetector.TRUSTED);
    }

    private static JsonNode scan(ScanService service, byte[] raw) {
        return service.scan(raw, "rid-1").body();
    }

    private static boolean flagged(JsonNode body) {
        return FakeDetector.ids(body).contains("history.domain_flagged");
    }

    // test_scan_returns_the_result_and_records_only_the_allowed_columns
    @Test
    void scanReturnsTheResultAndRecordsOnlyTheAllowedColumns() {
        var store = memory();
        var body = scan(service(store, new DictCache()), Emails.shop("dmarc"));
        assertThat(body.path("verdict").asString()).isEqualTo("phishing");
        assertThat(body.path("cached").asBoolean()).isFalse();
        var row = store.latest(1).getFirst();
        assertThat(row.signalIds()).containsExactly("auth.dmarc_pass", "content.credential_request", "content.urgency",
                "links.ip_host"); // weight-0 indicators are stored too
    }

    // test_second_identical_scan_is_served_from_the_cache_and_still_recorded
    @Test
    void secondIdenticalScanIsServedFromTheCacheAndStillRecorded() {
        var store = memory();
        var service = service(store, new DictCache());
        var raw = Emails.plain("Hello, the receipt for your order.\n");
        var first = scan(service, raw);
        var second = scan(service, raw);
        assertThat(List.of(first.path("cached").asBoolean(), second.path("cached").asBoolean())).containsExactly(false, true);
        assertThat(second.path("verdict")).isEqualTo(first.path("verdict"));
        assertThat(store.latest(10)).hasSize(2);
        assertThat(detector.analyses.get()).isEqualTo(1);
    }

    // test_cached_email_still_gets_a_fresh_history_check
    @Test
    void cachedEmailStillGetsAFreshHistoryCheck() {
        var service = service(memory(), new DictCache());
        var a = Emails.shop("legit");
        var first = scan(service, a);
        assertThat(first.path("cached").asBoolean()).isFalse();
        assertThat(flagged(first)).isFalse();
        assertThat(scan(service, Emails.shop("flag")).path("verdict").asString()).isEqualTo("phishing");
        var again = scan(service, a);
        assertThat(again.path("cached").asBoolean()).isTrue();
        assertThat(flagged(again)).isTrue();
        assertThat(again.path("score").asInt()).isGreaterThan(first.path("score").asInt());
    }

    // test_outage_result_is_not_cached_and_recovery_drops_the_raise
    @Test
    void outageResultIsNotCachedAndRecoveryDropsTheRaise() {
        var store = new BrokenStore(true, false);
        var cache = new DictCache();
        var service = service(store, cache);
        var raw = Emails.plain("Please reply within 24 hours.\n");
        var during = scan(service, raw);
        assertThat(detector.facts.getLast().path("status").asString()).isEqualTo("unavailable"); // what the pipeline sent
        assertThat(List.of(during.path("history_status").asString(), during.path("raised_from").asString(),
                during.path("verdict").asString())).containsExactly("unavailable", "likely_legitimate", "suspicious");
        assertThat(cache.items).isEmpty(); // nothing from the outage is kept
        store.failRead = false;
        var after = scan(service, raw);
        assertThat(after.path("history_status").asString()).isEqualTo("ok");
        assertThat(after.path("raised_from").isNull()).isTrue();
        assertThat(after.path("verdict").asString()).isEqualTo("likely_legitimate");
        assertThat(after.path("cached").asBoolean()).isFalse();
        assertThat(scan(service, raw).path("cached").asBoolean()).isTrue();
    }

    // test_history_read_failure_gives_a_cautious_verdict_and_a_log_line
    @Test
    void historyReadFailureGivesACautiousVerdictAndALogLine() {
        var body = scan(service(new BrokenStore(true, false), new DictCache()), Emails.shop("legit"));
        assertThat(body.path("history_status").asString()).isEqualTo("unavailable");
        var failed = log.events("history_read_failed");
        assertThat(failed).isNotEmpty();
        assertThat(failed.getFirst()).containsEntry("error", "IllegalStateException").containsEntry("request_id", "rid-1");
        assertThat(log.lines().toString()).doesNotContain("10.0.0.5");
    }

    // test_history_write_failure_still_returns_the_result
    @Test
    void historyWriteFailureStillReturnsTheResult() {
        var body = scan(service(new BrokenStore(false, true), new DictCache()), Emails.plain("Hello, the receipt.\n"));
        assertThat(body.path("verdict").asString()).isEqualTo("likely_legitimate");
        assertThat(log.events("history_write_failed")).singleElement()
                .satisfies(e -> assertThat(e).containsEntry("error", "IllegalStateException"));
        assertThat(log.lines().toString()).doesNotContain("10.0.0.5");
    }

    // test_another_detector_version_misses_the_cache (a rollout starts cold; a rollback finds its own entries)
    @Test
    void anotherDetectorVersionMissesTheCache() {
        var cache = new DictCache();
        var raw = Emails.plain("Hello, the receipt.\n");
        var service = service(memory(), cache);
        assertThat(List.of(scan(service, raw).path("cached").asBoolean(), scan(service, raw).path("cached").asBoolean()))
                .containsExactly(false, true);
        detector.rulesVersion = "bbbbbbbbbbbb"; // the detector is redeployed with other rules
        assertThat(scan(service, raw).path("cached").asBoolean()).isFalse(); // 409 on the old entry, analysed again
        assertThat(scan(service, raw).path("cached").asBoolean()).isTrue();
        assertThat(cache.keys("static:")).extracting(k -> k.split(":")[1]).containsExactly("aaaaaaaaaaaa", "bbbbbbbbbbbb");
        assertThat(log.events("rules_version_changed")).singleElement()
                .satisfies(e -> assertThat(e).containsEntry("old", "aaaaaaaaaaaa").containsEntry("new", "bbbbbbbbbbbb"));
    }

    // test_a_mark_is_written_after_the_commit_and_seen_by_another_instance
    @Test
    void aMarkIsWrittenAfterTheCommitAndSeenByAnotherInstance() {
        var store = memory();
        var cache = new DictCache();
        var first = service(store, cache);
        var second = service(store, cache);
        assertThat(flagged(scan(first, Emails.shop("legit")))).isFalse();
        assertThat(cache.keys("flag:")).isEmpty(); // "not flagged" is never cached
        scan(first, Emails.shop("flag"));
        assertThat(cache.keys("flag:")).containsExactly("flag:aaaaaaaaaaaa:" + Emails.SHOP);
        assertThat(flagged(scan(second, Emails.shop("legit", 1)))).isTrue();
    }

    @Test
    void noMarkIsWrittenWhenTheRowWasNotRecorded() {
        var cache = new DictCache();
        scan(service(new BrokenStore(false, true), cache), Emails.shop("flag"));
        assertThat(cache.keys("flag:")).isEmpty(); // a mark never runs ahead of the database
    }

    // test_phishing_from_an_ordinary_domain_writes_no_flag
    @Test
    void phishingFromAnOrdinaryDomainWritesNoFlag() {
        for (var kind : List.of("forged", "dmarc")) { // a DMARC pass in an uploaded file changes nothing
            var store = memory();
            var cache = new DictCache();
            var service = service(store, cache);
            var before = scan(service, Emails.shop("legit"));
            assertThat(scan(service, Emails.shop(kind)).path("verdict").asString()).as(kind).isEqualTo("phishing");
            assertThat(store.trustedFlagShas(Emails.SHOP, "b".repeat(64), 5)).as(kind).isEmpty();
            assertThat(cache.keys("flag:")).as(kind).isEmpty();
            var later = scan(service, Emails.shop("legit"));
            assertThat(later.path("indicators")).as(kind).isEqualTo(before.path("indicators"));
            assertThat(later.path("score")).as(kind).isEqualTo(before.path("score"));
        }
    }

    // test_a_verdict_raised_by_an_outage_writes_no_flag: the history can't be read, but the row is recorded
    @Test
    void aVerdictRaisedByAnOutageWritesNoFlag() {
        var store = new BrokenStore(true, false);
        var cache = new DictCache();
        var service = service(store, cache);
        var raised = scan(service, Emails.make("Shop <news@" + Emails.SHOP + ">", "lookalike", List.of(), "Hello.\n"));
        assertThat(List.of(raised.path("verdict").asString(), raised.path("score").asInt(), raised.path("history_status").asString()))
                .containsExactly("phishing", 35, "unavailable");
        assertThat(store.delegate.trustedFlagShas(Emails.SHOP, "b".repeat(64), 5)).isEmpty();
        assertThat(cache.keys("flag:")).isEmpty();
        assertThat(scan(service, Emails.shop("flag")).path("score").asInt()).isEqualTo(100); // phishing by its own score
        assertThat(store.delegate.trustedFlagShas(Emails.SHOP, "b".repeat(64), 5)).hasSize(1);
        assertThat(cache.keys("flag:")).hasSize(1);
    }

    // test_a_domain_is_clean_once_its_first_flag_is_deleted: a flagged scan is no flag itself
    @Test
    void aFlaggedScanMakesNoNewFlag() {
        var store = memory();
        var service = service(store, new DictCache());
        var first = Emails.shop("flag");
        scan(service, first);
        var later = scan(service, Emails.make("Shop <news@" + Emails.SHOP + ">", "lookalike", List.of(), "Hello.\n"));
        assertThat(flagged(later)).isTrue();
        assertThat(later.path("verdict").asString()).isEqualTo("phishing"); // 35, and 30 for the flag
        assertThat(store.trustedFlagShas(Emails.SHOP, "b".repeat(64), 5)).containsExactly(ScanService.sha256Hex(first));
    }

    // test_database_down_with_a_mark_still_flags_without_a_raise
    @Test
    void databaseDownWithAMarkStillFlagsWithoutARaise() {
        var cache = new DictCache();
        scan(service(memory(), cache), Emails.shop("flag")); // instance 1 writes the mark
        var body = scan(service(new BrokenStore(true, true), cache), Emails.shop("legit"));
        assertThat(flagged(body)).isTrue();
        assertThat(body.path("history_status").asString()).isEqualTo("ok");
        assertThat(body.path("raised_from").isNull()).isTrue();
    }

    // test_database_down_without_a_mark_stays_cautious
    @Test
    void databaseDownWithoutAMarkStaysCautious() {
        var body = scan(service(new BrokenStore(true, false), new DictCache()), Emails.plain("Please reply within 24 hours.\n"));
        assertThat(List.of(body.path("history_status").asString(), body.path("raised_from").asString()))
                .containsExactly("unavailable", "likely_legitimate");
    }

    // test_cache_down_goes_to_the_database
    @Test
    void cacheDownGoesToTheDatabase() {
        var service = service(memory(), new BrokenCache());
        scan(service, Emails.shop("flag"));
        var body = scan(service, Emails.shop("legit"));
        assertThat(flagged(body)).isTrue();
        assertThat(body.path("history_status").asString()).isEqualTo("ok");
        assertThat(log.events("cache_failed")).isNotEmpty();
    }

    @Test
    void aForeignMarkOfMoreThanFiveShasIsCountedWhole() { // a list of any length counts
        var cache = new DictCache();
        var shas = new ArrayList<String>();
        for (char c = 'a'; c <= 'g'; c++) {
            shas.add(String.valueOf(c).repeat(64));
        }
        cache.items.put("flag:aaaaaaaaaaaa:" + Emails.SHOP, JsonMapper.shared().writeValueAsString(shas));
        var body = scan(service(new BrokenStore(true, true), cache), Emails.shop("legit"));
        assertThat(flagged(body)).isTrue();
        assertThat(detector.facts.getLast().toString()).isEqualTo("{\"status\":\"ok\",\"trusted_flags\":7}");
        assertThat(log.events("cache_decode_failed")).isEmpty();
    }

    // test_an_email_never_flags_itself_through_its_mark
    @Test
    void anEmailNeverFlagsItselfThroughItsMark() {
        var service = service(memory(), new DictCache());
        var raw = Emails.shop("flag");
        assertThat(flagged(scan(service, raw))).isFalse();
        assertThat(flagged(scan(service, raw))).isFalse(); // its own SHA-256 is in the mark
        assertThat(flagged(scan(service, Emails.shop("legit")))).isTrue(); // and the mark flags another email
    }

    // test_a_new_rules_version_restores_the_mark_from_the_database
    @Test
    void aNewRulesVersionRestoresTheMarkFromTheDatabase() {
        var store = memory();
        var cache = new DictCache();
        scan(service(store, cache), Emails.shop("flag"));
        detector.rulesVersion = "bbbbbbbbbbbb";
        assertThat(flagged(scan(service(store, cache), Emails.shop("legit")))).isTrue(); // from the database
        assertThat(cache.items).containsKey("flag:bbbbbbbbbbbb:" + Emails.SHOP); // and the mark is back for the new version
    }

    // test_same_scans_give_the_same_verdicts_through_valkey_and_through_the_database_only
    @Test
    void sameScansGiveTheSameVerdictsThroughTheCacheAndThroughTheDatabaseOnly() {
        var sequence = List.of(Emails.shop("legit"), Emails.shop("dmarc"), Emails.shop("legit", 1), Emails.shop("flag"),
                Emails.shop("legit", 2), Emails.shop("flag"), Emails.shop("flag", 3), Emails.shop("legit"),
                Emails.plain("Please reply within 24 hours.\n"));
        var withCache = verdicts(sequence, new DictCache());
        var databaseOnly = verdicts(sequence, new NoCache());
        assertThat(withCache).isEqualTo(databaseOnly);
        assertThat(databaseOnly).anyMatch(v -> v.endsWith("true")); // the sequence does exercise the history signal
    }

    private List<String> verdicts(List<byte[]> sequence, Cache cache) {
        var service = service(memory(), cache);
        var out = new ArrayList<String>();
        for (var raw : sequence) {
            var body = scan(service, raw);
            out.add(body.path("verdict").asString() + " " + body.path("score").asInt() + " " + flagged(body));
        }
        return out;
    }

    // test_an_entry_this_version_cannot_read_is_a_miss
    @Test
    void anEntryThisVersionCannotReadIsAMiss() {
        var cache = new DictCache();
        var service = service(memory(), cache);
        var raw = Emails.shop("forged");
        var key = "static:aaaaaaaaaaaa:" + ScanService.sha256Hex(raw);
        cache.items.put(key, "{\"verdict\": \"phishing\", \"score\": 100, \"indicators\": []}"); // an older format
        var body = scan(service, raw);
        assertThat(body.path("cached").asBoolean()).isFalse();
        assertThat(body.path("verdict").asString()).isEqualTo("phishing");
        assertThat(cache.items.get(key)).contains("\"findings\""); // rewritten in the current format
        cache.items.put("flag:aaaaaaaaaaaa:" + Emails.SHOP, "{\"not\": \"a list\"}");
        assertThat(flagged(scan(service, Emails.shop("legit")))).isFalse();
        assertThat(log.events("cache_decode_failed")).hasSizeGreaterThanOrEqualTo(2);
        assertThat(log.events("cache_failed")).isEmpty();
    }

    // test_undecodable_bytes_in_valkey_are_a_miss
    @Test
    void undecodableBytesInTheCacheAreAMiss() {
        var body = scan(service(memory(), new GarbageCache()), Emails.plain("Hello, the receipt.\n"));
        assertThat(body.path("cached").asBoolean()).isFalse();
        assertThat(body.path("verdict").asString()).isEqualTo("likely_legitimate");
        assertThat(log.events("cache_decode_failed")).isNotEmpty();
    }

    @Test
    void anEntryThatIsNotJsonOrIsEmptyIsAMiss() {
        var cache = new DictCache();
        var raw = Emails.plain("Hello, the receipt.\n");
        var key = "static:aaaaaaaaaaaa:" + ScanService.sha256Hex(raw);
        cache.items.put(key, "{not json");
        assertThat(scan(service(memory(), cache), raw).path("cached").asBoolean()).isFalse();
        assertThat(log.events("cache_decode_failed")).hasSize(1);
        cache.items.put(key, "[]"); // falsy in Python: a silent miss
        assertThat(scan(service(memory(), cache), raw).path("cached").asBoolean()).isFalse();
        assertThat(log.events("cache_decode_failed")).hasSize(1);
    }

    @Test
    void aCachedEntryTheDetectorCannotReadIsRedoneOnce() {
        var cache = new DictCache();
        var raw = Emails.plain("Hello, the receipt.\n");
        var key = "static:aaaaaaaaaaaa:" + ScanService.sha256Hex(raw);
        // Passes the API's own check, but the (fake) detector can't read evidence that isn't a list: 422 bad_static.
        cache.items.put(key, "{\"input_type\":\"email\",\"sender_domain\":\"example.com\",\"email_sha256\":\""
                + ScanService.sha256Hex(raw) + "\",\"findings\":[{\"id\":\"x\",\"reason\":\"r\",\"evidence\":\"text\"}],"
                + "\"notes\":[]}");
        var outcome = service(memory(), cache).scan(raw, "rid-2");
        assertThat(outcome.cached()).isFalse();
        assertThat(detector.analyses.get()).isEqualTo(1);
        assertThat(log.events("cache_decode_failed")).singleElement()
                .satisfies(e -> assertThat(e).containsEntry("error", "BadStatic"));
    }

    @Test
    void aRolloutGivesOneRedoAndASecondMismatchIs503() {
        var service = service(memory(), new DictCache());
        detector.mismatches.set(1);
        assertThat(scan(service, Emails.plain("Hello.\n")).path("verdict").asString()).isEqualTo("likely_legitimate");
        assertThat(detector.analyses.get()).isEqualTo(2);
        detector.mismatches.set(2);
        assertThatThrownBy(() -> scan(service, Emails.plain("Hello again.\n")))
                .isInstanceOfSatisfying(DetectorException.Unavailable.class, u -> assertThat(u.reason()).isEqualTo("status"));
    }

    @Test
    void theHistoryFactIsCheckedOnlyForAnEmailWithASenderDomain() {
        var service = service(memory(), new DictCache());
        scan(service, Emails.plain("Hello.\n"));
        scan(service, "Verify your account now: http://192.0.2.1/login".getBytes(StandardCharsets.UTF_8));
        assertThat(detector.facts).extracting(f -> f.path("status").asString()).containsExactly("ok", "skipped");
        assertThat(detector.facts.getFirst().path("trusted_flags").asInt()).isZero();
    }

    @Test
    void theDetectorsShaMustBeTheInputsSha() {
        var service = service(memory(), new DictCache());
        assertThatThrownBy(() -> scan(service, Emails.plain("WRONG-SHA\n"))).isInstanceOf(ScanService.ShaMismatch.class);
    }

    @Test
    void aFailureInTheRulesIsAnalysisFailedAndNothingIsKept() {
        var store = memory();
        var cache = new DictCache();
        assertThatThrownBy(() -> scan(service(store, cache), Emails.plain("FAIL-RULES\n")))
                .isInstanceOfSatisfying(DetectorException.AnalysisFailed.class, f -> assertThat(f.errorClass()).isEqualTo("ValueError"));
        assertThat(store.latest(10)).isEmpty();
        assertThat(cache.items).isEmpty();
    }

    @Test
    void theRequestIdGoesOnToTheDetector() {
        scan(service(memory(), new DictCache()), Emails.plain("Hello.\n"));
        assertThat(detector.requestIds).containsExactly("rid-1");
    }

    // test_request_log_line_has_no_email_content (the pipeline's own lines; the request line is ApiHttpTest's)
    @Test
    void noLogLineHoldsEmailContent() {
        var service = service(new BrokenStore(true, true), new BrokenCache());
        scan(service, Emails.make("Bank <alerts@examp1ebank.test>", "Unusual sign-in", List.of(), "http://203.0.113.5/x\n"));
        var all = JsonMapper.shared().writeValueAsString(log.lines());
        for (var phrase : List.of("unusual sign-in", "Unusual sign-in", "examp1ebank", "203.0.113", "Subject", "10.0.0.5")) {
            assertThat(all).doesNotContain(phrase);
        }
    }
}
