# Intended differences between today's Flask app and the Spring Boot API (phase 1)

These are the only differences the contract suite and the differential run accept between `legacy` and `java` (the
Spring Boot API). `legacy` is the Flask app of the submitted version (tag `submission`) with the corrected detector and
the new rule for domain flags; its HTTP part hasn't changed. Any other difference is a bug, or a question for the
project owner. The same table is in the README, under "Phase 1: intended differences from the Flask app" (in
"Assumptions"), and `tests/test_allowed_differences.py` checks that the two tables are identical. Approved by the
project owner.

| # | Difference | Where the suite checks it |
|---|---|---|
| 1 | 404, 405 and 500 errors, and the 400 for a body that can't be read (broken chunked framing), return JSON `{"error": ...}` instead of Werkzeug's HTML page. | `test_contract.py` (`assert_error_body`, `test_a_broken_chunked_body_is_400`), `test_differential.py` (an HTML error on the legacy side against a JSON error on the Java side) |
| 2 | The JSON byte format differs: Jackson doesn't sort keys or escape non-ASCII. The parsed JSON is identical. | every comparison is of parsed JSON |
| 3 | A new failure mode: the detector being down or slow gives 503 `{"error": "the analysis service is unavailable"}` within about 11 s; a crash in the rules gives a JSON 500 `{"error": "the analysis failed"}`. | `test_faults.py` (`detector_stopped`, `slow_input`), `test_contract.py` (`test_a_crash_in_the_rules_is_500_with_the_security_headers`) |
| 4 | Pasted text over 500,000 bytes (a multipart `text` field) gets 413 `{"error": "pasted text is larger than 500 KB"}` instead of the misleading `upload is larger than 1024 KB`. | `test_contract.py` (`assert_too_large(pasted=True)`) |
| 5 | More than 10 multipart parts gives 413 (Flask allows 1,000). | Java unit tests |
| 6 | `X-Request-Id` is echoed only if it matches `^[A-Za-z0-9._-]{1,64}$`; otherwise a new 32-hex id replaces it. | `test_contract.py` (`test_request_ids_are_echoed_when_valid`) |
| 7 | Cross-site browser POSTs (`Sec-Fetch-Site: cross-site` or `same-site`, or an `Origin` whose host:port differs from `Host`) are refused with 403 `{"error": "cross-site request refused"}`. | `test_contract.py` (`test_cross_site_posts_are_refused`, Java only) |
| 8 | The API starts while the database is down. Migrations run in a separate one-shot job (`migrate`), and the API connects with a role that may only read and add scan rows. | compose health checks, Java integration tests |
| 9 | The database is not published to the host. The new stack uses a new volume (`phishdet-triage_pgdata`). | `docker compose ps`, `docker volume ls` |
| 10 | The old static UI is gone: `/static/*` gives 404 after auth, and the new UI's assets are under `/assets/*`. | `test_contract.py` (`test_the_old_static_ui`) |
| 11 | `AUTH_SECRET_ARN` or `DB_SECRET_ARN` makes the API refuse to start, until the AWS track adds the Secrets Manager provider. | Java unit tests |
| 12 | Log lines gain `ts` and `level`; there are new events; framework lines use `event: spring` instead of `gunicorn`. | `check_logs.py` |
| 13 | A history `limit` with surrounding whitespace, underscores or non-ASCII digits falls back to 20 (Python's `int()` accepts them; Java's parser doesn't). | `test_contract.py` (`test_history_limit_that_only_python_parses`) |
| 14 | `/history` and `/dashboard` serve the new UI (200 with `index.html`) after auth; the Flask app gives 404. | `test_contract.py` (`test_the_ui_pages`, both apps) |
| 15 | With the database paused, the Java API answers a scan with the cautious verdict in about 6 s; the Flask app hangs for more than 30 s (the contract suite pins that hang: a scan with a 15 s client timeout times out). | `test_faults.py` (phase `db_paused`: `test_database_paused_a_flask_scan_hangs` on Flask, `test_database_down_gives_the_cautious_verdict_and_caches_nothing` on Java) |
| 16 | After the first Valkey error in a scan, the scan's other cache calls are skipped (so fewer `cache_failed` lines; it is what keeps a cache outage under 5 s per scan). The domain's reputation mark is then not read in that scan: if the database fails too, the verdict is raised where the Flask app could still flag the domain from the mark. | `test_faults.py` (phases `cache_paused` and `cache_stopped`: `test_cache_down_gives_the_same_verdicts_quickly`, `test_cache_down_the_history_still_flags_a_domain`; under 5 s on Java), Java unit tests |
| 17 | The new UI: Paste and Upload tabs, only the open tab is scanned, plus the History and Dashboard pages. | the UI's tests (`frontend/src/pages/pages.test.tsx`, Vitest, run in the API image's build), not the contract suite |
| 18 | A request with both `Transfer-Encoding: chunked` and `Content-Length` is read by its chunks (Tomcat drops the `Content-Length` before the API sees it), answered, and its connection closed; gunicorn refuses it with 400. | `test_contract.py` (`test_transfer_encoding_chunked_with_a_content_length`, `test_after_chunked_with_a_content_length_the_connection_is_closed`, both apps) |
| 19 | A body shorter than its Content-Length (the client stops sending) gets 400 from Tomcat, where the Flask app parses the bytes that came. | `test_contract.py` (`test_a_body_shorter_than_its_content_length`, both apps) |
| 20 | A `TRACE` request gets 405 from Tomcat before any filter runs, so before auth: without credentials the Flask app answers 401. TRACE stays off on the API, which is Tomcat's default; no client needs it. | `test_contract.py` (`test_trace_is_refused`, both apps) |
| 21 | A request line with characters that must be percent-encoded, such as a raw `\|` in the query, gets 400 from Tomcat itself, before auth and without the app's JSON or headers; the Flask app answers it. | `test_contract.py` (`test_a_raw_pipe_in_the_query`, both apps) |
| 22 | A urlencoded body over 1 MiB sent in chunks (no `Content-Length`) gets 413 `{"error": "upload is larger than 1024 KB"}`; the Flask app scans its first 1,048,576 bytes and ignores the rest. | `test_contract.py` (`test_chunked_urlencoded_bodies_over_1_mib`, both apps) |

## Not differences (Flask's behaviour, which the Java API mirrors)

Observed on the Flask app on 2026-12-18 and pinned by the contract suite:

- A whole multipart body of exactly 1,048,576 bytes is refused with 413, like 1,048,577; the largest accepted is
  1,048,575 bytes (Werkzeug's multipart parser stops at the limit itself).
- The 500,000-byte limit applies to a multipart `text` field only. An urlencoded body is limited only by the 1 MiB
  request limit: a `text` field of more than 500,000 bytes is accepted there, and a body of 1,048,576 bytes too.
- The Basic scheme name is case-insensitive; base64 must be strict (no missing padding, no extra spaces); the
  credentials must be UTF-8; the user name ends at the first colon.
- A repeated `Host` or `Content-Length` header gets 400 from the HTTP server itself (gunicorn on the Flask app,
  Tomcat on the API), before the app runs; neither answer is the app's JSON or carries its headers. A repeated
  `Content-Type` gets 400 on both too, before auth (gunicorn's page on the Flask app, JSON on the API).
- An empty file part with a filename wins over the `text` field, so the request is "empty" (400).
- A malformed multipart body (no boundary parameter, no closing boundary, or a part without
  `Content-Disposition`) is read as an empty form, so the scan gets the same 400 JSON as an empty request.

## No longer kept for parity

Phase 1 left the detector's known errors in both apps, so that their answers could be compared. They are fixed in the
detector and in the database's rule, so in both apps at once (README, "Known limitations before production"):

- the crash on a bracketed URL: the step that checks a crash is now a mail nested too deeply for Python's parser, which
  is a 500 on purpose;
- the slow patterns; the slow input of the fault run is now a long Content-Type header, slow in Python's own library;
- a DMARC pass in an uploaded file, forged or real, flagging its sender domain;
- a verdict raised during a history outage stored as a flag.

A chunked urlencoded text over 1 MiB became difference 22: the API refuses it, and the Flask app still scans only its
first 1,048,576 bytes.
