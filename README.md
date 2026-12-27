# Phishing detector

A rule-based email phishing detector and the service around it: a Spring Boot API with a React UI, the detector as an
internal Python service, PostgreSQL for the scan history, Valkey as a cache and Amazon Cognito for the sign-in (a
stand-in for it locally), run with docker compose.
`infra/` holds the Terraform of its AWS target: written and checked with scanners and mocked tests, never applied.

The version submitted for the assignment, a Flask app that Terraform deployed on AWS, is the tag `submission`; "The
submitted version" says what it was and what was measured on it. Nothing is deployed at the moment.

## What it does

The detector (`phishing_detector/`, Python standard library only) reads one email and reports whether it is likely phishing and why.
It is rule-based: every point of the score comes from a named indicator with its evidence, and each rule has its own tests.
The priority is precision: when it says "phishing" it should be right, even if that means missing phishing that has no
visible tell; "suspicious" is the level that trades some false alarms for more catches.

**Input.** A raw email with headers (`.eml`, or a text file in that format), or just the body text.
For body-only input the authentication, sender and history checks are skipped, and the result says so.

**Indicators** (weights in [`scoring.py`](phishing_detector/scoring.py), one table):

| Family | What is checked |
|---|---|
| Authentication | SPF, DKIM and DMARC results from the topmost `Authentication-Results` header only; the lower ones can be written by the sender. A missing header is neutral. |
| Sender | Display name that shows another domain's address or names a brand the mail doesn't come from; sender domain that imitates a protected brand (homoglyphs such as `examp1ebank`, `exarnplebank` or Cyrillic letters, small edit distance, brand plus extra words); punycode; Reply-To or Return-Path at another domain. |
| Links | Bare IP hosts; link text that shows another domain than the link; lookalike domains; a brand in front of or in the path of an unrelated domain (`examplebank.test.login.example.net`, `files.example.net/examplebank/`); a brand named in the mail with no link to it; the recipient's address in a link (also base64-encoded), as phishing kits use to pre-fill a fake login; redirect parameters and AMP pages; free hosting, storage and form services; "Sign in" / "View document" buttons; punycode; `user@host` tricks; `javascript:`/`data:` URLs; password fields in the email; often-abused TLDs; URL shorteners; unusual ports. |
| HTML tricks | A lot of text hidden with CSS (a short hidden preview line is normal); invisible characters inside words; a mail that is just an image with a link. |
| Wording | Urgency, threats, credential requests, payment pressure, prize bait and generic greetings, each counted once. |
| Attachments | From MIME metadata only: programs and scripts, macro-enabled Office files, HTML/SVG files, archives and disk images, double extensions and the right-to-left override trick, a harmless declared type on a risky file, an archive password in the text. |
| History | Earlier phishing verdicts for the same sender domain (the API only, see below). |

**Score and verdict.** The score is the sum of the indicator weights, capped at 100:
`phishing` from 50, `suspicious` from 25, `likely_legitimate` below 25.

**Safety.** Emails are treated as hostile data: links are parsed as text and never fetched or resolved,
HTML is never rendered, and attachment payloads are never decoded (a test asserts it).
Evidence shows domains, defanged URLs (`hxxp://evil[.]example/login`), matched phrases and attachment names,
never full email addresses or the subject.

**History without poisoning.** An earlier phishing verdict counts against a sender domain only if the domain is itself a
lookalike of a brand's. An ordinary domain is never flagged: an uploaded file doesn't prove who sent it, also when it
says that DMARC passed, so anyone could put a bank's address in the From line of a phishing mail and make the bank's
real mail look suspicious afterwards. A flag counts only in the organisation whose member scanned the mail. The scan must also reach the phishing score (50) by itself: a verdict raised
because the history was unavailable makes no flag, and neither does a scan that the history itself flagged, so the
evidence "N earlier phishing scan(s)" now usually says 1. What this still allows is under "Known limitations before
production" in Security.

**When the history is unavailable** (for example the database is down), the scan still runs (fail-open),
but carefully: the result says `history_status: unavailable`, the CLI and the UI show a warning, and if an earlier
flag on the sender domain (+20) could have pushed the score over the next threshold, the verdict is raised one level
with the reason `history unavailable`. The score itself still counts only what is in the email.
An outage can therefore produce extra `suspicious` results and, from 30 points on, extra `phishing` ones, but never a
phishing mail rated lower than with the history up; a test checks this for every sample. Failing closed (refusing to
scan, or rating everything phishing) would turn a database outage into an outage of the whole service, and failing open
without the raise would quietly miss mail that the history would have caught.

Example:

```text
$ python -m phishing_detector scan samples/phishing_spoofed_bank.eml
Verdict: PHISHING (score 100/100)
Input: email with headers
Indicators (9):
  [+30] links.ip_host: A link points to a bare IP address instead of a domain name (hxxp://203[.]0[.]113[.]45:8080/examplebank/verify)
  [+30] wording.generic_greeting: Generic greeting instead of the recipient's name ("dear customer")
  [+25] auth.dmarc_fail: DMARC failed: the From domain is probably spoofed (dmarc=fail)
  [+25] wording.credentials: Asks to verify an account or to enter a password ("confirm ... identity")
  [+15] auth.spf_fail: SPF failed: the sending server isn't allowed to send for that domain (spf=fail)
  [+15] wording.threat: Threats of suspension, closure or other trouble ("card ... locked"; "unauthorized activity")
  [+0] links.nonstandard_port: A link uses an unusual port number (hxxp://203[.]0[.]113[.]45:8080/examplebank/verify)
  [+0] sender.reply_to_mismatch: Replies would go to a different domain than the sender's (replies go to example[.]net)
  [+0] sender.return_path_mismatch: The bounce address (Return-Path) is at another domain (common for mailing services too) (bounces go to example[.]net)
Notes:
  - History check skipped: no scan history was provided.
```

## Architecture

```mermaid
flowchart LR
  user(["Browser, smoke_test.py"])
  subgraph stack["docker compose, project phishdet-triage"]
    api["api: Spring Boot 4.2, Java 25<br/>sign-in, /api/*, /healthz, /readyz, the React UI"]
    subgraph backend["network backend: internal, no route out"]
      det["detector: phishing_detector<br/>gunicorn, 4 sync workers, 10 s timeout"]
      db[("db: PostgreSQL 18<br/>volume phishdet-triage_pgdata")]
      cache[("cache: Valkey 8")]
      mig["migrate: Flyway, once, as the owner"]
    end
    subgraph idp["network idp: internal, no route out"]
      cog["cognito: moto plays Amazon Cognito"]
      first["first-admin: groups and the first admin, at every start"]
    end
  end
  user -- "127.0.0.1:8000, the only published port" --> api
  api -- "/internal/v1, HTTP/1.1" --> det
  api -- "phishdet_app: SELECT, INSERT" --> db
  api --> cache
  api -- "sign-in, refresh, sign-out" --> cog
  mig --> db
  first --> cog
```

- **One source per concern.** Python keeps the parsing, the checks, the weights, the thresholds, the cautious verdict,
  the trusted signals and `rules_version`; Java keeps HTTP, sign-in, the database, the cache and the logs, and passes the
  detector's JSON through untouched. The detector service has two calls, because the API needs the sender domain
  before it can read the history: `POST /internal/v1/analysis` (the raw bytes → the email's own analysis, cacheable by
  its SHA-256) and `POST /internal/v1/verdict` (that analysis plus the history fact → the result). A rules version
  that changed between the two calls (a rollout) gives 409 and the scan is redone once.
- **A scan** takes these steps: the cached analysis or a new one, the history check in PostgreSQL, the verdict, the
  analysis cached unless the history was unavailable, and the row recorded, each database step in a transaction of its
  own that names the person's organisation. No retries on a timeout or a 5xx: a hostile input would cost twice. The
  detector being down or stuck gives 503 within about 11 s, or 16 s if it falls silent between the two calls; its sync
  workers are killed after 10 s, so one slow input stalls one process, not the service.
- **A start in two steps.** `/healthz` says that the API answers, `/readyz` that people may come: its first slow calls
  are over. While it starts it calls the sign-in service, fetches the public keys, reads the history, opens all eight
  connections to the database and has the detector judge a made-up mail, which counts nowhere. After 20 s it counts as
  ready in any case, and later nothing that fails makes it unready again: no other instance would do better without the
  database.
- **Bounded waits.** PostgreSQL: a connection within 3 s, statements 3 s, the socket 5 s; the detector: a connection
  within 3 s, the analysis 11 s, the verdict 5 s; Valkey: 1 s, and after one failure a scan skips the cache for the rest
  of its steps; Cognito: 2 s a call, and calls for 20 requests at once. The rest is refused as busy, a sign-in with 429 and
  everything else with 503: a stranger's flood must not look like a fault of the service, whose alarm on 5xx answers
  rolls a deployment back. A database outage gives the cautious verdict in about 6 s, and a scan with the cache down
  stays under 5 s (the fault runs check both). Calculated, with everything at its limit: the detector 32 s, if the rules
  change in the middle and the scan is redone, a silent database 8 s for each of two reads and the write, the renewal of
  the sign-in 2 s and a silent cache 1 s. That makes 59 s, without the wait for a turn. CloudFront and the load balancer
  give up after 60 s, and the person then gets a 504; a stop waits only 25 s.
- **Slow clients.** Every request has a virtual thread, so a client that sends or reads byte by byte holds a connection and
  some memory, not one of a few threads that everybody shares. A client that falls silent in the middle of a request is
  given up after 15 s, or up to 30 s inside a multipart form. If its body is missing it gets 408, if its headers are, no
  answer; the connection is closed at most 15 s later.
  - A person has at most 16 open scans on an instance, and only one of them reads its body at a time. The seventeenth,
    and a scan that has waited 10 s for its turn, get 429 `{"error": "too many scans at once; wait for one to finish"}`.
  - At most 16 scans and history reads work at once, whoever sent them; the others wait.
  - An instance takes at most 1,000 connections, and the next ones wait. It has 2 GB of memory, half of that for Java's
    heap: with 1 GB and three quarters for the heap, large mails and clients that didn't read their answers got the
    container killed. The kernel keeps at most 64 KB of an answer that isn't read (`config/WebConfig.java`).
  - Virtual threads don't share the processor by time, and on half a processor Java runs them all on one real thread: a
    costly form would keep the health check waiting for as long as it is read. So eight real threads carry them
    (`-Djdk.virtualThreadScheduler.parallelism=8` in `backend/Dockerfile`), and the system shares the processor among
    these.
  - The image holds the API's jar unpacked. With Spring Boot's loader for jars within a jar, many requests at once could
    stop a fresh instance for good, because its virtual threads waited for each other (`backend/Dockerfile` has the details).
  - `contract_tests/slow_clients.py` attacks a running API in nine ways while a normal person works; CI runs a short version.
- **The schema belongs to the migrate job** (Flyway, V1-V5), which runs as the owner before the API starts; the API
  never runs DDL and logs in as `phishdet_app`, a login that the same job makes. The `trusted` column is computed by
  PostgreSQL, so the API needs no poisoning rule of its own.
- **Tomcat reads the forms**, and only the one of `POST /api/scan`, after the sign-in check, in memory
  (`backend/src/main/java/phishdet/web/ScanForm.java`; the limits are in `config/WebConfig.java` and `application.yml`).
  The bytes it finds decide the email's SHA-256, its cache key and its history row. So the tests hold forms written as
  Chrome, Firefox, curl, Python's requests and .NET write them, each with the exact bytes that must be scanned. Where
  Tomcat gets one wrong, the test says so, and so does [How the API reads requests](#how-the-api-reads-requests).
- **HTTP hardening:** request ids are kept only when they look like ids; a cross-site browser write (`Sec-Fetch-Site`
  cross-site or same-site, or a foreign `Origin`) gets 403; every error the app answers is JSON (some malformed
  requests never reach it: Tomcat refuses them with its own 400 page).
- **Logs** are JSON lines, one event each with the request id, plus `ts` and `level`; framework lines are
  `event: spring` and keep only the error's class name on warnings and errors.

**One scan** (`ScanService`; the analysis and the verdict come from the detector service):

```mermaid
flowchart LR
  req(["POST /api/scan"]) --> static{"Analysis cached?<br/>Valkey static:#lt;org#gt;:#lt;rules_version#gt;:#lt;sha256#gt;"}
  static -->|"miss"| analyze["Detector: parse the email, run the rules<br/>headers, sender, links, wording, attachments"]
  analyze -.->|"save for 1 h, unless the history is down"| static
  static -->|"hit"| query[("PostgreSQL: up to 5 trusted flags<br/>of the organisation, index-only scan")]
  analyze --> query
  query --> score["Detector: score and verdict<br/>sum of weights, capped at 100"]
  score --> insert[("PostgreSQL: INSERT INTO scans")]
  insert --> resp(["JSON result"])
```

### When something is down

`/healthz` and the pages need nothing else. Nothing on the way of a sign-in reads PostgreSQL or Valkey, so a scan goes on
without its database, and with a sign-in that is at most 5 minutes old also without Cognito. The fault runs in
`contract_tests/test_faults.py` check it.

| Down | A scan | After 5 minutes signed in | Sign in | Sign out | History | Accounts |
|---|---|---|---|---|---|---|
| PostgreSQL | works, with the cautious verdict; not saved | works | works | works | 503 | works |
| Valkey | works; every mail is analysed again | works | works | works | works | works |
| Cognito | works | 503, the cookies stay | 503 | 503, but the cookies are cleared | works | 503 |
| PostgreSQL and Cognito | works, cautious; not saved | 503, the cookies stay | 503 | 503, but the cookies are cleared | 503 | 503 |
| Detector | 503 | works | works | works | works | works |

An API that starts while Cognito is down becomes ready without the public keys that a sign-in is checked with, and answers
503 to every call until it gets them; one that has them keeps them for up to 10 hours.

### The AWS target

`infra/` describes in Terraform how the service would run on AWS: private Fargate tasks in three zones behind
CloudFront, a web firewall and an internal load balancer; a Multi-AZ database and cache; a Cognito user pool behind a
private endpoint; separate roles; an audit trail; sign-in roles for CI, which no workflow uses yet. It is **written,
and checked with scanners and mocked tests only; it was never applied**. [docs/aws_target.md](docs/aws_target.md) has
the reasons, the order of work, the estimated cost, and what is left out or uncertain.

## Repository layout

| Path | What |
|---|---|
| `phishing_detector/` | The detector: parser, rule checks (`checks/`), weights and verdict (`scoring.py`), brand and TLD lists (`data/`), command line (`python -m phishing_detector`). Standard library only. |
| `detector_service/` | `phishing_detector` as an internal HTTP service for the API (Flask on gunicorn), its image, and `requirements.lock`, which the test runner installs too. |
| `backend/` | The Spring Boot API (Java 25, Gradle with locked and verified dependencies), its Flyway migrations, unit and integration tests, and `Dockerfile` (UI, dependencies, tests, unpacked jar, JRE runtime). |
| `frontend/` | The React UI (Vite, TypeScript, Tailwind), built into the API's image; `src/api/fixtures` are API responses the contract suite recorded. |
| `standin/` | The local stand-in for Amazon Cognito: moto as a server with sessions added, its image and its hash lock. Never shipped. |
| `docker-compose.yml` | The local stack (project `phishdet-triage`): api, migrate, first-admin, detector, db, cache, cognito. |
| `samples/` | Fifteen synthetic samples (13 emails with headers, 2 body-only texts). |
| `tests/` | pytest: the detector, the detector service and the scripts. |
| `contract_tests/` | The black-box HTTP suite against the API; `oracle.py`, what the API must answer, from the detector library with a history in memory; the differential and fault runs; the log check. |
| `compose.test.yml`, `tests.Dockerfile` | The test stacks (project `phishdet-test`) and the Python test runner image, driven by `scripts/contract.sh`. `compose.load.yml` adds the limits of the load test's stack. |
| `scripts/` | `contract.sh` (the test runs in compose), `ci_local.sh` (the CI jobs as local commands), `ci_image_check.sh` (the image check), `check_repo.py` (the repository rules), `check_release_age.py` and `lock_requirements.py` (the 7-day rule and the Python locks), `tf_check.sh` (the checks of `infra/`), `smoke_test.py`, `load.sh` and `load_test.py` (the load test, [docs/load_test.md](docs/load_test.md)), `fetch_datasets.py` and `evaluate.py` (evaluation). |
| `infra/` | The target AWS design, as code only: checked with scanners and mocks, never applied. |
| `docs/` | `aws_target.md` (the design in `infra/`), `evaluation.md`, `load_test.md`, and `screenshots/` of the submitted version's deployment. |
| `.github/workflows/ci.yml` | CI. |

## Run locally

The shell blocks in this README are bash (Git Bash on Windows). On macOS, start `bash` first: in the default zsh, a
`#` comment at the end of a typed or pasted line is not a comment (option `INTERACTIVE_COMMENTS` is off) and becomes
arguments of the command.

### Python environment (Python 3.13)

```bash
python3.13 -m venv .venv                  # Windows: py -3.13 -m venv .venv
source .venv/bin/activate                 # Windows: source .venv/Scripts/activate
pip install --require-hashes -r detector_service/requirements.lock -r requirements-dev.lock
```

Install the two files together. On Windows, pytest and click (Flask's) also need `colorama`, and only
`requirements-dev.lock` pins it, with the marker `sys_platform == "win32"`, so other platforms skip it. In hash mode
pip refuses a dependency that isn't pinned, so the detector's lock alone doesn't install on Windows. This locked
install has not been run on a Windows host yet: the Windows line was checked only in a Linux container, where a test
reads every locked package's Windows dependencies (`tests/test_windows_lock.py`).

### Command line (no dependencies)

```bash
python -m phishing_detector scan samples/phishing_lookalike_sender.eml
python -m phishing_detector scan samples/plain_phishing.txt --json
```

### The service with docker compose

The API with its UI, the detector service, PostgreSQL 18, Valkey 8, a stand-in for Amazon Cognito and two one-shot jobs
(the migrations and the first admin). Every image is pinned by digest, and every build and test runs in Docker: nothing
is installed on the host but Docker.

```bash
cp .env.example .env        # then set your own POSTGRES_PASSWORD, APP_DB_PASSWORD, ORG_ADMIN_PASSWORD and COOKIE_KEY
openssl rand -base64 32     # prints a value for COOKIE_KEY
docker compose -p phishdet-triage -f "$(pwd)/docker-compose.yml" up -d --build --wait
docker compose -p phishdet-triage -f "$(pwd)/docker-compose.yml" ps -a   # migrate and first-admin "exited (0)"; the others healthy
```

The first build downloads the JDK, Node and Gradle with the locked dependencies (about 0.7 GB) and runs the UI checks
and the Java unit tests; later builds reuse the layers. Open http://127.0.0.1:8000 in Chrome or Firefox and sign in as
`admin@local` with your `ORG_ADMIN_PASSWORD`; the same form then asks for a password of your own (15 to 64 characters).
The pages: Scan (paste or upload), History (the latest 100 scans, with filters), Dashboard and, for an admin, Accounts
(add people, change a role, disable an account, reset a password). Only `127.0.0.1:8000` is
published; the database, the cache and the stand-in are reachable only inside the stack (`docker compose -p phishdet-triage -f ... exec db sh -c 'psql -U "$POSTGRES_USER" phishdet'`).
Stop with `docker compose -p phishdet-triage -f "$(pwd)/docker-compose.yml" down`; `down -v` also deletes the local
database.

- **Always name the project and the file** (`-p phishdet-triage -f ...`). The project name is not `phishing-detector`,
  the one the submitted version (tag `submission`) uses, so this stack never shares containers or a volume with a clone
  of that version: its database is the volume `phishdet-triage_pgdata`, and the submitted version's
  `phishing-detector_db-data` is neither mounted nor migrated.
- **Two database logins.** `POSTGRES_USER` / `POSTGRES_PASSWORD` own the schema; only the `migrate` job uses them.
  The API logs in as `phishdet_app` with `APP_DB_PASSWORD` and may only read and add scan rows. The `migrate` job makes
  that login after the migrations and gives it the password at every run, so a new `APP_DB_PASSWORD` needs only another
  `up`. PostgreSQL reads `POSTGRES_PASSWORD` once, when the volume is new: changing that needs `down -v` (and loses the
  local history).
- **If `up` stops at `first-admin` or `cognito`**, its log says why (`... logs first-admin cognito`): the rule that the
  name or the password in `.env` breaks, or the ids to put into the compose file.
- **The stand-in for Cognito keeps people in memory.** When it restarts it knows nobody. Run `up` again: `first-admin`
  makes `admin@local` anew, with the password from `.env`, and you choose your own again. A browser that was signed in
  shows "the sign-in service is unavailable", also after the `up`, until you press "Sign out" there. The scans stay in
  PostgreSQL, under the same name. For the same reason a new `ORG_ADMIN_PASSWORD` in `.env` counts only after `down` and
  `up` (without `-v`): the stand-in then forgets every local account.
- **A second organisation**, or a new first admin when nobody can sign in to the old one (another `ORG_ADMIN`):

  ```bash
  read -rs ORG_ADMIN_PASSWORD && export ORG_ADMIN_PASSWORD   # the temporary password, 15 to 64 characters
  ORG_NAME=globex ORG_ADMIN=dana docker compose -p phishdet-triage -f "$(pwd)/docker-compose.yml" run --rm first-admin
  unset ORG_ADMIN_PASSWORD
  ```
- **Without a database** the API starts and scans, with the cautious verdict, but saves nothing, and the history answers
  503; **without `CACHE_URL`** it caches nothing (same verdicts, slower); without any `COGNITO_*` and `COOKIE_KEY` it
  starts, but answers every `/api/` call with 503 `sign-in is not configured`. No setting turns the sign-in off.

The API. `/healthz`, `/readyz`, the pages, and `POST` and `DELETE /api/session` are open; every other `/api/` call needs a signed-in
person.

| Call | What it does |
|---|---|
| `POST /api/scan` | scans the multipart field `email` or the form field `text`; the result as JSON plus `cached` |
| `GET /api/history?limit=20` | the latest scans (1 to 100) with who made them: an employee's own ones, for an analyst or an admin the whole organisation's |
| `GET /api/version` | the app's and the rules' version |
| `GET /healthz` | exactly `{"status":"ok"}` as soon as the API answers |
| `GET /readyz` | the same once the first slow calls are over, 503 before that; an instance that stops takes no new connections |
| `POST /api/session` | signs in: JSON `name`, `password` and, with a temporary password, `new_password` |
| `GET /api/session` | who is signed in |
| `DELETE /api/session` | signs this browser out |
| `PUT /api/session/password` | changes the own password: JSON `current` and `new` |
| `GET /api/users` | for admins, like the three below: everybody in the own organisation |
| `POST /api/users` | adds a person: JSON `login` and `role` (`employee`, `analyst` or `admin`); the answer is the only place that ever shows the temporary password |
| `PATCH /api/users/{id}` | JSON `role`, or `disabled` as true or false |
| `POST /api/users/{id}/password` | gives the person a new temporary password |

With `curl`, sign in once, then send the cookies along (the password goes in through standard input, so it is in no
command line; the file `cookies.txt` is as good as your sign-in for up to 8 hours). The first command is for an account
that has its own password already, and runs in the Python environment above:

```bash
read -rsp "Password: " PASSWORD
PASSWORD=$PASSWORD python -c 'import json, os; print(json.dumps({"name": "admin@local", "password": os.environ["PASSWORD"]}))' \
  | curl -s -c cookies.txt -H "Content-Type: application/json" --data-binary @- http://127.0.0.1:8000/api/session
curl -s -b cookies.txt -F "email=@samples/phishing_spoofed_bank.eml" http://127.0.0.1:8000/api/scan
curl -s -b cookies.txt -X DELETE http://127.0.0.1:8000/api/session; rm cookies.txt; unset PASSWORD
```

### The stand-in for Cognito

The local stack and CI need no AWS account: `standin/` runs [moto](https://github.com/getmoto/moto) 5.2.7 as a server and
makes the user pool and the app client with the same settings as `infra/platform/cognito.tf`. The API finds it through
its settings (`COGNITO_ENDPOINT`, `COGNITO_JWKS_URL`) and otherwise runs the code it would run on AWS. moto has no session
tracking, which signing out one browser needs; `standin/sessions.py` adds it, and stops at any other version of moto,
because it changes moto from inside.

**It protects nothing.** It signs with a test key from moto's public package, so whoever reaches it can make a sign-in for
anybody. It sits on an internal network without a published port, which the detector can't reach, and the API refuses to
start on ECS with `COGNITO_ENDPOINT` set.

Where it differs from Cognito, and what covers the difference:

| The stand-in | Cognito | Covered by |
|---|---|---|
| Access tokens live an hour, refresh tokens for ever | 5 minutes and 8 hours | The API's own limit, `ACCESS_TOKEN_MAX_AGE`: 30 s in the tests, so every run renews and ends sign-ins. Unit tests with a set clock, assertions in `infra/`. The end after 8 hours is not shown locally. |
| A disabled person can still renew | The disable ends every session | The API signs the person out everywhere first; a test fails without that. |
| Never locks a name | 5 wrong passwords, then up to 15 minutes | Unit tests with a client that answers as AWS documents it. |
| Tells an unknown name from a wrong password | One answer for both | The API gives one 401 for both. |
| `ANNA` and `anna` are two people | One | The API lower-cases names; a test signs in with capitals. |
| Any kind of sign-in works for the app client | Only the two it allows | The API uses only those; an assertion in `infra/`. |
| Temporary passwords never expire, no rules for passwords | 7 days, 15 characters | Our own rules come first. The expiry is not shown locally. |
| Refuses passwords of 99 characters | Up to 256 | Our limit is 64. |
| Takes the answer to a first-password step under another name, at any time | Within 3 minutes; the name is not tried yet | The API answers in the same request, with the name whose password was just checked. |
| One key signs everything, for any pool | Two keys, which change | Unit tests with two keys and with a new one; an ID token is refused by its type. |
| Checks no AWS rights, signatures or endpoint policies | Checks all three | Assertions in `infra/`; only a real pool can show it. |
| Never slow, busy or broken | Quotas, outages | The fault runs pause it and cut it off; unit tests with a busy one. |
| An unknown refresh token gives a 500 page | A refusal | Unit tests with AWS's answer. Here the page says that the service is unavailable until "Sign out". |
| Error messages hold names, even tokens | Not documented | The API logs codes, never messages, and the log check looks for names and tokens. The stand-in's own log is not kept. |
| Forgets everybody at a restart | Keeps them | `first-admin` runs at every start. |
| Refresh tokens of 36 characters | Longer; the size is not published | Tests at the size limits of the cookies. |
| Sends each listed person with the id only, any number of them | All attributes, at most 60 a page | The API reads four fields and never asks for more than 60. |
| Lets somebody be removed from a group they aren't in | Not known | The API removes only from groups that Cognito has just listed. |
| Reads the roles again at a renewal | Only implied | Every new role ends with a sign-out everywhere. |
| Our sessions have no limit, and their error codes are a guess | 20 per person; the oldest unused one ends | Unit tests with every documented code. |
| Public keys over http | https, through the endpoint | The same code with another address. |
| Has no `RevokeToken`, no `GetTokensFromRefreshToken` and no rotation of refresh tokens | Has all three | The API uses none of them; an assertion in `infra/` keeps rotation off. |
| Writes the issuer in one form | Has two forms | The issuer is a setting from Terraform's output; which form the tokens hold is on the list for a real pool. |

[docs/aws_target.md](docs/aws_target.md) lists what has to be tried on a real pool.

### How the API reads requests

What a client notices, each pinned by the contract suite (`contract_tests/test_contract.py`) or the API's own tests:

- **Sizes.** A body of 1,048,576 bytes or more is refused whole with 413 `{"error": "upload is larger than 1024 KB"}`,
  a chunked one too; it is never cut to its first MiB. (An urlencoded body may have exactly 1,048,576.) A multipart
  `text` field over 500,000 bytes gets 413 `{"error": "pasted text is larger than 500 KB"}`; an urlencoded one has only the
  1 MiB limit. A form has at most 10 parts, each with at most 8 KB of headers.
- **What the limits don't count.** Tomcat reads a multipart form up to its closing boundary: what a chunked body holds
  after it isn't counted. Parts without a name are skipped, so they aren't among the 10 parts or in the 500,000 bytes of
  text; the 1 MiB of the body and the 8 KB of headers do count them.
- **The most expensive forms found**, each 1 MiB: nameless parts whose headers are full of `=?`, which Tomcat takes for
  broken encoded words, about 0.6 s on two processors and 1.3 s on half a one, as in the ECS task (2.9 s and 6.5 s without
  `-XX:MaxJavaStackTraceDepth=10` in `backend/Dockerfile`); and nothing but the tiniest parts, about 0.2 s and 0.5 s, and
  1.3 GB of short-lived memory. Only a signed-in person can send them.
- **Input.** Only the first `email` file counts. If its file name is empty (no file was chosen), the first `text` field is
  scanned, even when another `email` file follows. An empty file with a name wins over the `text` field, so the request is
  empty (400). A malformed multipart body (no boundary, broken off within a part's headers or data, lines that end with LF
  alone) reads as an empty form: the same 400. But after a whole part, a broken boundary line ends the form (`--x ` with a
  space, `--xJUNK`, or the body's end after `--x` or `--x-`): what came before is scanned, and the parts after it are lost.
  A part without `Content-Disposition` is skipped.
- **A body shorter than its `Content-Length`** gets 400 `{"error": "bad request"}`, but a multipart form that has arrived
  whole, with its closing boundary, is scanned.
- **Text is UTF-8.** Any other byte becomes U+FFFD, also when it is percent-encoded and when the part names another
  charset, which isn't read. An urlencoded body that holds such a byte unescaped reads as an empty form (400). Browsers
  send the UI's forms in UTF-8.
- **Odd file names.** Tomcat decodes a name that looks like an encoded word of a mail header (`=?UTF-8?B?...?=`). Broken
  base64 in one, in any field's name too, makes the whole form unreadable (400); an unknown charset or a broken `=ZZ`
  doesn't. A name that comes out empty, or is nothing but spaces and tabs, counts as no file chosen: the `text` field is
  scanned.
- **Errors** are JSON `{"error": ...}`, 404, 405 and 500 too, with the security headers and a request id. The detector
  down or stuck gives 503 `{"error": "the analysis service is unavailable"}` within about 11 s, or 16 s if it falls silent
  between its two calls; a crash in the rules gives 500 `{"error": "the analysis failed"}`.
- **Tomcat answers some requests itself**, before the sign-in check and without the API's JSON or headers: 400 for a raw
  character that must be percent-encoded (such as `|` in the query), or a repeated `Host` or `Content-Length`. `TRACE`
  (405) and a repeated `Content-Type` (400) are refused before the sign-in check too, but with the API's JSON and headers.
  A request with both `Transfer-Encoding: chunked` and `Content-Length` is read by its chunks, answered, and its
  connection closed.
- **Who may call what.** An unknown path under `/api/` answers 401 to a stranger, like a known one, and 404 to somebody
  signed in. A 401 clears the cookies, except that of a refused sign-in; a 503 of the sign-in service keeps them, except
  after a sign-out and after a change of the own password that stopped half-way.
- **Both cookies count only together.** The refresh cookie opens only next to an access cookie of the same sign-in, and the
  access cookie, however fresh, only next to that refresh cookie. So an answer that was on its way during a sign-out can
  bring its access cookie back, but signs nobody in.
- **No answer in time is not a no.** When Cognito doesn't answer a new password within 2 s, the API can't know whether it
  holds. The 503 then says so: try the new one, or else the old one.
- **JSON calls** take only `Content-Type: application/json` (else 415), at most 4,096 bytes (else 413), and the fields
  above as strings, `disabled` as true or false (else 400). Other fields are ignored.
- **Request ids.** `X-Request-Id` is echoed only if it matches `^[A-Za-z0-9._-]{1,64}$`; otherwise a new 32-hex id
  replaces it.
- **Cross-site writes.** A POST, PUT, PATCH or DELETE with `Sec-Fetch-Site: cross-site` or `same-site`, or with an
  `Origin` whose host and port differ from `Host`, gets 403 `{"error": "cross-site request refused"}`.
- **History limit.** `limit` takes ASCII digits with an optional sign and is kept between 1 and 100; 0 or anything
  else gives 20.

### Migrations (runbook)

The `migrate` service runs Flyway once as the owner before the API starts (`docker compose ... up` does it). V1 to V4 are
idempotent; V5 runs once. On a database made by the submitted version's own `migrate()`, Flyway baselines at version 0:
V1 and V2 change nothing; V3 adds the API's role and grants, and takes the right to create temporary tables in the
database away from PUBLIC; V4 gives the `trusted` column its current rule, for the old rows too. V4 rewrites the table
under an exclusive lock: 1 to 4 s for 200,000 rows and 5 to 12 s for a million, depending on the load (PostgreSQL 18.4
in Docker; expect longer on RDS). Until it ends nothing can read or write the history. If it can't get the lock within
5 s it fails, changes nothing, and can be run again. V5 gives every scan an organisation and an author, and lets the
API's login see and add only the rows of the organisation its transaction names; the API of an earlier version can no
longer read or write the table after it. If a run is
interrupted while building the index (V2), Flyway records it as failed. Remove the failed entry, then run `migrate`
again, which drops the invalid index and builds it anew:

```bash
docker compose -p phishdet-triage -f "$(pwd)/docker-compose.yml" exec db sh -c 'psql -U "$POSTGRES_USER" phishdet -c "DELETE FROM flyway_schema_history WHERE NOT success"'
docker compose -p phishdet-triage -f "$(pwd)/docker-compose.yml" run --rm migrate
```

Scans from before V5 have no organisation: nobody sees them and they flag nothing. To give them to a person:

```bash
docker compose -p phishdet-triage -f "$(pwd)/docker-compose.yml" exec db sh -c 'psql -U "$POSTGRES_USER" phishdet -c "UPDATE scans SET org = '"'local'"', login = '"'admin'"' WHERE org IS NULL"'
```

Two jobs at once are safe: Flyway polls a session-level advisory lock, so the waiting one holds no snapshot that the
index build would wait for.

### Updating the dependency locks

Network on; each lock lists only releases at least 7 days old.

- Python: pip resolves each lock inside the pinned Python image (so the Python version and platform stay the same),
  using only releases at least 7 days old, and `scripts/lock_requirements.py` writes the lock from pip's report. The
  pip call and the script's options are in the script's docstring. From the repository root (`build/` is git-ignored;
  in Git Bash on Windows, set `MSYS_NO_PATHCONV=1` first):

  ```bash
  mkdir -p build
  PIP="pip install --dry-run --ignore-installed --uploaded-prior-to P7D --report /out/report.json"   # as in scripts/lock_requirements.py
  IMAGE=python:3.13.18-slim@sha256:09a17cad02668ae61ece136b4fd36ac3849e14f670ebedb637ea3e15580525bc
  # detector_service/requirements.lock (the detector's image and the test runner), from its requirements.txt:
  docker run --rm -v "$(pwd):/src:ro" -v "$(pwd)/build:/out" $IMAGE $PIP -r /src/detector_service/requirements.txt
  python scripts/lock_requirements.py build/report.json detector_service/requirements.txt > detector_service/requirements.lock
  # standin/requirements.lock (the local stand-in for Cognito, never shipped), from its requirements.in:
  docker run --rm -v "$(pwd):/src:ro" -v "$(pwd)/build:/out" $IMAGE $PIP -r /src/standin/requirements.in
  python scripts/lock_requirements.py build/report.json standin/requirements.in > standin/requirements.lock
  # requirements-dev.lock (the test tools), from pytest alone:
  docker run --rm -v "$(pwd):/src:ro" -v "$(pwd)/build:/out" $IMAGE $PIP pytest==9.2.0
  python scripts/lock_requirements.py build/report.json "pytest==9.2.0" > requirements-dev.lock
  # its Windows-only line, resolved on its own and appended:
  docker run --rm -v "$(pwd):/src:ro" -v "$(pwd)/build:/out" $IMAGE $PIP colorama
  python scripts/lock_requirements.py build/report.json colorama --marker 'sys_platform == "win32"' >> requirements-dev.lock
  ```

  The Windows-only line, `colorama` with the marker `sys_platform == "win32"`, needs that separate resolve: pip
  evaluates markers on the machine that resolves, so a Linux resolve never lists it. The `--marker` option of
  `lock_requirements.py` marks each line. Written by hand in the committed locks: the detector lock's first two lines,
  and in the dev lock the note in parentheses on its first line, the blank line before the Windows line and the
  one-line comment above it.
- npm: `npm install --package-lock-only --allow-remote=all` inside the Node image of `backend/Dockerfile`'s `web` stage.
  `.npmrc` keeps `min-release-age=7`, no scripts and `allow-remote=none`; regenerating needs `--allow-remote=all` on
  that one command, because `@tailwindcss/oxide-wasm32-wasi` bundles its own packages. `npm ci` in the image build
  runs with `allow-remote=none`. After any regeneration, `python scripts/check_release_age.py frontend/package-lock.json`
  must pass: it fails on any package resolved from outside the npm registry or without a sha512 hash.
- Gradle, inside the JDK image and in one command, because a changed version doesn't pass the old list of hashes:
  `./gradlew --write-locks --write-verification-metadata sha256 dependencies resolveDependencies`. Empty `<components>`
  first, so that the old versions leave the list, and start with an empty Gradle cache: Gradle leaves out the parent
  POMs that it has already read. Then compare the new hashes with the checksum files on Maven Central before committing.
- `python scripts/check_release_age.py <locks>` checks the 7-day rule against the registries for every lock.

### Tests

```bash
python -m pytest -q          # in the environment above: tests/ only (pytest.ini)
```

- **Python** (`tests/`): the detector, the detector service and the scripts. In Docker, with the hash-locked packages:
  `bash scripts/contract.sh pytest`.
- **Java unit tests and the UI's checks** (TypeScript, ESLint, Vitest, the build): inside the API image's build,
  `docker build -f backend/Dockerfile --target build .` The `build` stage needs both the UI's `web` stage and the
  `test` stage, and stops before the runtime image; `--target test` alone runs only the Java unit tests.
- **Integration** (`scripts/contract.sh`, the only caller of docker in these runs; nothing mounts the Docker socket):
  `java` runs the Java integration tests against PostgreSQL, Valkey and the stand-in for Cognito, the contract suite
  against the API, the sign-in suite with two browsers on two instances, the differential run, the fault runs (database
  paused, stopped or unroutable, cache paused or stopped, detector stopped, Cognito paused, unroutable or down together
  with the database, a flood of sign-ins, a slow input, the API stopped under load, slow clients), smoke and the log
  checks; `all` runs `pytest` and `java`. The differential run scans a fixed sequence (`contract_tests/scenarios.py`) from
  an empty database and cache, once with Valkey and once without, and compares every answer and the history with
  `contract_tests/oracle.py`, which runs the same steps through the detector library with a history in memory.
- **The load test** (`scripts/load.sh`, on Linux only): ordinary people at fixed rates against one copy of the API with half
  a processor or a whole one. [docs/load_test.md](docs/load_test.md) has the rule.
- **The CI jobs locally**: `bash scripts/ci_local.sh`. It needs Docker with buildx, Python 3.13 (as `python`, or set
  `PYTHON`), gitleaks v8.30.1 on `PATH`, `sha256sum` and `curl`; for `infra/` also terraform 1.17, tflint 0.65,
  checkov 3.4.0 and the AWS provider in the folder that `TF_PLUGIN_DIR` names (only CI downloads it).

The tests were run on Linux (containers) and on Windows (Git Bash with Docker Desktop).

### CI

`.github/workflows/ci.yml` runs on every push to any branch and every pull request, with no AWS credentials:

- **tests**: Python from the hash-locked files (`detector_service/requirements.lock` and `requirements-dev.lock`);
- **images**: the API and the detector, each built for linux/amd64 and started with the hardening flags (read-only
  root, /tmp in memory, no capabilities, no privilege gain) and no database, cache or detector. The image's own user
  must be 10001, for a runtime that passes no `--user`; `/healthz` must be exactly `{"status":"ok"}`, the container
  healthy, and the API ready although nothing it calls is there (`scripts/ci_image_check.sh`);
- **backend**: the API image's `build` stage (`--target build`): the UI checks, the Java unit tests and the jar;
- **integration**: `scripts/contract.sh all`;
- **supply**: the repository rules (`scripts/check_repo.py`: every image pinned by digest, in Dockerfiles, compose files
  and the workflow; Actions by SHA; script modes; line endings; no references to private working notes, in the files
  and messages of every commit since main, and no number that could be an AWS account ID), the 7-day rule on every
  lock, the Gradle wrapper jar's checksum;
- **gitleaks** over the whole history (the official image, by digest);
- **infra**: the target design in `infra/`, through `scripts/tf_check.sh`: format, validate, tflint, checkov and
  `terraform test` with mocked providers, with no access to AWS.

Actions are pinned to commit SHAs. `scripts/ci_local.sh` runs the same commands locally, before a push, except the
tests that need git or the Java sources (the test image has neither). It proves the commands it runs, not the workflow
file or the runner's tools.

## Security

| | Employee | Analyst | Admin |
|---|---|---|---|
| Scan a mail | yes | yes | yes |
| History | the own scans | the organisation's | the organisation's |
| Accounts of the organisation | no | no | yes, but not the own one |
| Change the own password, sign out | yes | yes | yes |

- **Sign-in.** Everybody has an account `name@organisation` in Amazon Cognito. Our own form sends the password to our
  API, which passes it on to Cognito; nothing else of ours stores or logs it. The API keeps Cognito's two tokens in two
  cookies, encrypted with `COOKIE_KEY` (AES-256-GCM), `HttpOnly`, `Secure` and `SameSite=Strict`, so no script can read
  them and they work only through this API. The access token is checked on every call (signature, issuer, client,
  expiry, name and role) and renewed after 5 minutes, which is when a change made in Cognito takes effect; after 8 hours
  one signs in again. A new `COOKIE_KEY` signs everybody out. There is no list of ended sessions: every call would have to
  ask a shared store, and the up to 5 minutes are the price of not having one. Why this way: Cognito's own page would need a domain and a
  way out to the internet; the paid tier Essentials is free at this size and lets one browser sign out alone; and the
  one-shot job `first-admin` turns its session tracking on, because the Terraform provider can't.
- **Passwords** have 15 to 64 characters of any kind, with no space at either end. A temporary one works for 7 days and must be
  replaced at the first sign-in. Not built from NIST's advice (SP 800-63B-4): a list of leaked passwords, and a final
  stop after 100 wrong tries.
- **Roles.** An employee scans and sees the own scans; an analyst sees the organisation's; an admin also looks after its
  accounts. A person has exactly one role, and with none or two of them nobody gets in. An admin's calls name people and
  groups only of the admin's own organisation, so somebody of another one is as unknown as nobody (404). A new role,
  a disabled account and a reset password end the person's sessions at the next renewal, within 5 minutes; but every
  change of an account first asks Cognito whether the caller is still an admin, so one who has just been removed changes
  nothing more. Nobody changes the own account that way, so an organisation doesn't lose its last admin by accident. A
  test calls every endpoint the app has as everybody it can meet, and fails for one it doesn't know.
- **Signing out** ends only this browser. A password change ends every browser of the person: at the next renewal, so
  within 5 minutes. While Cognito can't be reached, a sign-out still clears the cookies, but the session itself lives on
  for up to 8 hours; the page says so. Cognito locks a name after 5 wrong passwords for up to 15 minutes, so somebody
  who knows a name can keep its owner from signing in.
- **Organisations** share the installation, not the data. Every query names the person's organisation, and a policy in
  PostgreSQL (row-level security) refuses rows of any other one, so a forgotten condition shows nothing foreign; a test
  removes each of the two and expects the other to hold. The differential run also scans the same mails first in one
  organisation and then in another, whose answers and history must look as if it were alone. The policy protects against
  our own mistakes, not against somebody who controls the API's process.
- **Responses** carry `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. The UI never renders
  email HTML or turns server data into links (a test reads every source file for the APIs that would allow it); links
  are shown defanged.
- **Containers** run as UID 10001 with a read-only root filesystem, /tmp in memory, no Linux capabilities,
  `no-new-privileges` and a process limit. Only the API's port is published, on 127.0.0.1; the detector, the database
  and the cache sit on an internal network with no route out.
- **Database rights.** The API logs in as `phishdet_app`, which may only read and add its organisation's scan rows; the schema belongs to
  the `migrate` job.
- **Logs** are JSON lines with request ids, organisations, roles, statuses, verdicts, scores and error class names, never
  email content, addresses, database hosts, people's names, passwords or tokens (`contract_tests/check_logs.py` checks every line of the test runs).
- **Dependencies** are pinned to exact versions, each public for at least 7 days when it was pinned, so a broken or
  compromised release has time to be noticed and yanked: Python from hash locks (`pip install --require-hashes`,
  wheels only), npm from `package-lock.json` with sha512 hashes and no install scripts, Gradle from lock files with
  SHA-256 verification metadata. `scripts/check_release_age.py` checks the rule against the registries in CI. Base
  images are pinned by digest.

### Known limitations before production

The submitted version had two weaknesses, found in a review on 2026-11-08: a crafted email of a few dozen KB kept a
worker busy for half a minute or more, and one uploaded mail with a forged `Authentication-Results` header made a real
domain's later mail look suspicious. Both causes in our own code are fixed. This is what was done and what remains.
Uploading takes an account, but the mail itself can come from anyone: its sender can write it so and wait
for a user to upload it.

**1. A crafted email can still take seconds, or fail.**

- *Fixed.* The patterns and loops whose time grew with the square of the input (addresses in links and names, the
  greeting, wrapped links, HTML nesting, long host names) now read it once and find the same as before.
  `tests/test_speed.py` allows each of its mails of about 200 KB 5 s of CPU time, and compares the new patterns with the
  old ones on random text. The submitted version needed from 6 s to many minutes for most of these mails.
- *Fixed.* A link, header or charset that Python's library can't parse no longer ends the scan with a 500, and most
  unusual headers no longer hide the body or the sender: the header is repaired and read once more, and the mail gets
  the findings it has without the damaged piece (`tests/test_damaged_mail.py`, `tests/test_links.py`). If the repaired
  header fails again or leads to no parts, the 500 stays: an error is better than a score of 0 for a mail that was not
  read.
- *Two caps.* At most 200 links are checked, in mail and now in pasted text too, and at most 200 addresses in each
  recipient header (`To`, `Cc`, `Delivered-To`, `X-Original-To`). A link after 200 others is not judged; for pasted text
  that is new. Text and headers are never cut: whatever follows the cut would be hidden.
- *What remains* is mostly in Python's own library. Measured in the detector's container on an 8-core server, each mail
  sent to a detector that had just started:
  - an address header (`From`, `To`, `Cc`, `Reply-To`) of thousands of commas is the slowest: 35 KB takes 5 to 6 s, 50
    KB 10 s, 60 KB is a 503. Of thousands of words, 50 KB takes 5 s, and 60 KB runs out of memory;
  - a `Content-Type` header of thousands of parameters costs memory first: 100 KB takes 1.5 s, 150 KB 2.5 s, and 200 KB
    is a 503. If the type in it is written unusually too, the header is repaired and read again: 75 KB takes 2 s, and
    100 KB is a 503;
  - a `Subject` of thousands of encoded words costs memory too: 70 KB is fine, 80 KB and more is a 503;
  - tens of thousands of tiny parts cost time: 250 KB takes 1 s, 900 KB 4 s;
  - about 900 parts nested in each other with many short lines: 200 KB takes 4 to 9 s, depending on the load;
  - 800 recipients that almost match the long links of the mail: 200 KB takes 4 to 7 s. This loop is our own.
  A process keeps part of the memory after such a mail, so the next big one can fail at a smaller size (seen: a
  `Subject` of 60 KB, a `Content-Type` of 100 KB).
- *A mail with about 970 or more parts nested in each other* is too deep for the parser: the scan ends with a 500 and
  the mail is not scored. That is deliberate: judging its raw text instead would call real phishing "likely legitimate".
- *What limits it.* The detector answers one request per process. gunicorn kills a process that is busy for 10 s, and
  when the container (256 MB, no swap) runs out of memory, only the process with the big mail dies. That mail gets a
  503, and the scans in the other processes are answered (measured: 240 of 240 after 30 such mails). Four such mails at
  once hold all four processes: other scans then wait up to 10 s. The upload limit is 1 MB (pasted text: 500 KB).
- *A next step:* refuse a mail with a header longer than a few KB (refuse it, not cut it), and limit the rate of
  requests at the edge. The rate limit is already written (`infra/service/waf.tf`), but `infra/` is not deployed. A
  limit on the request size doesn't help: these mails are smaller than many ordinary ones.

**2. A text part with a file name is not read.** It counts as an attachment (`Content-Type: text/html; name=x.txt`), and
attachments are described, never opened. A phishing mail of 95 points written this way scores 0. The same holds for a
mail whose `Content-Type` or `Content-Transfer-Encoding` is too damaged to be read even after the repair above: its
parts go unread. A sender in a `From` header that breaks the rules, and an attachment's name without quotes, may be read
only in part. All this was the same in the submitted version.

**3. What the history flag still allows.**

- *Fixed.* Only a lookalike domain is flagged now (see "History without poisoning"), so a forged or a real DMARC pass in
  an uploaded file changes nothing for an ordinary domain.
- *What remains.*
  - A real domain that the detector takes for a brand's lookalike by mistake can still be flagged by one upload. The flag
    adds 20 points to its later mail in the same organisation and has no expiry: rows are never deleted. Deleting the
    domain's phishing rows clears it.
  - An ordinary domain that really sends phishing, such as a hacked mailbox's, is not remembered.
  - While the history is unavailable, the verdict is raised for every sender domain, also for those that can't be flagged.
- *How to go further.* Receive the mail through a server we run and trust only the `Authentication-Results` header that this
  server writes ([RFC 8601, section 5](https://www.rfc-editor.org/rfc/rfc8601#section-5)), or check SPF, DKIM and DMARC
  ourselves; then flag any domain on reports from several independent senders, with an expiry.

**4. What the sign-in still allows.**

- Somebody who knows a name can keep its owner from signing in with wrong passwords, 15 minutes at a time and again after
  each lock. Who is signed in already works on at least until the next renewal; whether Cognito renews during a lock has
  not been tried. For an organisation the way out is a new first admin whose name nobody can guess; the real end is a
  second factor.
- Two connections that send wrong passwords without a pause keep the sign-in busy (429) for everybody else. The limit per
  address at the edge (`infra/service/waf.tf`) stops one address, not many. IPv6 is off there, because one host has a
  whole block of its addresses, so a visitor without IPv4 can't open the site.
- A browser that is left open stays signed in for up to 8 hours; there is no shorter limit for an idle one.
- After a sign-out that was answered 503 this browser can't try again: its cookies are gone already.
- A disabled person works on for up to 5 minutes, also in a copy of the cookies made earlier. After a sign-out such a copy
  works for up to 5 minutes; after one that was answered 503, or without any sign-out, for up to 8 hours. A new password,
  a new role, a reset or a disable ends it sooner.
- Somebody with a real sign-in, even one who was disabled within the last 8 hours, can send stale cookies without a pause
  and take the 16 places that an instance has for renewals. Others whose 5 minutes are over then see "busy". Such a person
  also uses up Cognito's quota, and with 16 places faster than with the 4 of before; but with 4, ordinary people would be
  refused before the processor is busy (calculated). In the same way an admin of any organisation can take both places that an
  instance has for work on accounts.
- A person has at most 20 sessions; the 21st sign-in ends the one used least recently.
- Every app in the same AWS account and region shares Cognito's quotas, and those for account changes can't be raised:
  two admins of large organisations at once may see "busy". One person with several accounts can use them up on purpose,
  and so delay disables and password changes in every organisation.
- Two admins who take the role from each other, or disable each other, in the same moment both succeed. The way back is
  `first-admin` with a new name.
- The page lists at most 1,000 analysts and employees of an organisation. Whoever is beyond that can be changed only in
  Cognito itself.
- A taken-over API can act on every organisation's people and read every organisation's scans.
- The tabs of a browser share the cookies, so they load anew when somebody signs in or out in one of them. A mail that was
  pasted in another tab but not checked yet is lost.
- People can't be deleted, only disabled; their scans stay.

**5. What slow clients and many scans still allow.**

- The limits are for each person on each instance, not for all people together: several accounts can do more. They bound
  the memory that one account takes and put its costly forms one after the other, but many requests at full speed still
  keep the processor busy, and everybody else waits.
- What follows about attacks, fresh instances, 202 requests, a stop and slow readers was measured in one night on one
  machine: Spring Boot 4.2.1, half a processor and 2 GB for the API, half a processor for the detector, as in
  `infra/service/tasks.tf`. The series ran in two parts, because its watchdog stopped it once when other programs needed the
  machine; nothing was repeated. The connections to the database, the cache and the sign-in service had no TLS there. On AWS
  they have, so look at `connections_opened` in the log first. The runs with 1,000 connections further down are older, from
  before Spring Boot 4.2.1, and one of them had 1 GB.
- Some attacks make the health check slower than the tests ask for: 95 % within 1 s, none over 5 s. Every run had a fresh
  container, a minute of ordinary use and then the attack for at least a minute, up to about one and a half, until the other
  person had finished a round of sign-in, scan and history. The connections are counted over all of that time, the other
  numbers from the 15th second on:

  | Attack | Connections opened | `/healthz`, 95 % within | Slowest | What another person notices |
  |---|---|---|---|---|
  | 100 connections of two accounts, mails of 1 MB (3 runs) | 3,700 to 9,200 | 1.1 to 3.5 s | 2.4 to 16 s | the one scan of each run got 503 after 24 to 33 s; 1 of 4 sign-ins got 503 (3 of 11 with the first seconds); the history takes 13 to 17 s |
  | The same with one account | 4,800 | 3.9 s | 6.7 s | all 3 scans got 503, after 11 to 13 s |
  | 500 connections, nobody signed in, that ask for the page's script and don't read it (3 runs, one met the rule) | 2,000 | 0.9 to 3.1 s | 1.3 to 6.3 s | a scan takes 0.1 to 0.3 s (0.1 to 0.2 s without the attack) |
  | 100 connections, nobody signed in, that send the JSON of a sign-in slowly | 320 | 2.0 s | 3.6 s | a scan takes 0.1 s |
  | 500 of these | 1,600 | 6.0 s | 7.4 s | a scan takes 0.1 s; 1 of 38 sign-ins got 503 |
  | 100 connections of one account, forms of almost 1 MB without an end | 3,400 | 5.8 s | 8.7 s | a scan takes 3.8 s; 1 of 3 sign-ins got 503 |
  | 500 of these | 9,300 | 15 s | 25 s | a scan takes 7.6 s; 3 of 5 sign-ins got 503 |
  | 500 connections of one account, forms byte by byte | 4,500 | 38 s | 38 s | a scan takes 5.3 s; 1 of 3 sign-ins got 503 |

  Times of a scan are medians, and attacks without a number of runs ran once. In the first 15 s, while the connections are
  being opened, single health checks took up to 57 s. With 100 connections, forms byte by byte just keep the rule for the
  health check (95 % within 0.97 s), but another person notices them: a sign-in takes 0.7 s instead of 0.03 s, a scan 0.9 s
  instead of 0.1 s. The other 15 of the 28 runs of `contract_tests/slow_clients.py` met every condition, and no attack got
  the container killed or stopped it from answering afterwards. The refused scans waited first for one of the 16 shared
  places and then for the detector, which was at its own limit most of the time; the order is read from the code
  (`ScanController`), the shares of the two weren't measured.

  At the worst moment of the last attack, its first seconds included, three health checks in a row took longer than the 3 s
  that ECS gives the container's check, and after three it can replace the instance. All this is one instance; on AWS there
  are at least three (`infra/service/scaling.tf`). The web firewall there stops an address after about 500 requests in 5 minutes, or 100
  sign-ins (`infra/service/waf.tf`), but not at once: AWS speaks of
  [a delay that is usually below 30 s and can be several minutes](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-rate-based-caveats.html).
  So one address may be enough for three failed checks, and an attack that lasts takes more of them. None of this has been
  tried on AWS.
- An instance that has just started answers people without errors now, but slowly. 40 fresh instances, one at a time, got 72
  requests of two people at once at their first good `/readyz`; the two had signed in on another instance. All 2,880
  answers were 200, and again a minute later. The slowest of the 72 took 8 s in the median and 20 s at most, and a minute
  later still 6 s and 15 s: most of the wait comes from so many requests at once, not from the start. An earlier
  version without `/readyz`, asked at its first good `/healthz`, gave 503 on 18 of 20 instances, for 325 of 1,440 requests.
  Should it happen after all, one such burst sets off no alarm: failed reads of the history ring after three bad minutes of
  five, and 5xx answers take a running release back after two of three, each with five of them, which a single burst reaches
  only with ten or more across the turn of a minute (`infra/service/monitoring.tf`). An alarm that already rings when a
  release starts makes ECS ignore the alarms for it: then only new tasks that don't get healthy bring the old version back.
- A burst makes `/healthz` slow for some seconds, whether the detector works or not. With 72 requests at once and a silent
  detector it took up to 4.7 s in three runs, with a working one up to 7 s, and in an earlier run with a silent one 7.8 s;
  the container's check waits 3 s and gives up after three failures in a row. In the three runs it never had more than one
  in a row. So in the first seconds of a burst the health check misses the rule from above, and from the 15th second on it
  keeps it, with 1 s at most.
- A burst of 202 requests can be too much for sign-ins on half a processor, and not only just after the start. Two of the 202
  were sign-ins, and an instance answers 503 when its call to the sign-in service takes longer than 2 s. The same 40
  instances, about a minute and a half after they were ready:

  | Burst | Instances that refused a sign-in | Slowest request, median | At most |
  |---|---|---|---|
  | The first | 9 of 40 (16 of 80 sign-ins) | 3.7 s | 13 s |
  | The second, 30 s after the end of the first | 0 of 40 | 2.6 s | 6 s |

  The next try, right after the burst, went through each time. Such refusals in three of ten minutes set off the alarm on
  the sign-in service, although it works.
- 1,000 connections that send or read slowly keep an instance from everybody else, the health check too (after 30 s
  without an answer ECS replaces the task), and nobody has to be signed in for them. The limit saves the container from
  being killed, not the people from waiting. How many of such connections reach it through CloudFront and the load
  balancer has not been tried.
- A client that reads nothing and keeps its end open leaves up to 64 KB in the kernel after the API has closed the
  connection, and such a one no longer counts towards the 1,000. In a test without a load balancer, four rounds of 1,000
  of them within a minute got a container with 1 GB killed; one with 2 GB lived through eleven in three minutes, with 91
  MB left. The load balancer has connections of its own to the API; what it does with such clients has not been tried.
- While one browser tab uploads slowly, the same person's scan in another waits up to 10 s and is then asked to wait.
  An upload that broke off without closing its connection keeps the turn for 15 s, or up to 30 s in a multipart form:
  inside a part, Tomcat waits once more for the part's rest when it closes the part.
- A form that arrives byte by byte may take as long as it likes, and the API's shutdown waits for it for up to 25 s. With 100
  of them the container took 29 s to stop; ECS kills it after 45 s (`stopTimeout` in `infra/service/tasks.tf`). A single slow
  form is probably enough for that, because only one form of a person is read at a time; it wasn't measured on its own.
- A client that takes in only about 4 KB a second can get the page's script cut off. One with an ordinary receive window got
  two thirds of it before the end came after 57 s; with a very small window it arrived whole at 4, 5, 6 and 30 KB a second.
  An ordinary window at more than 4 KB a second hasn't been tried.
- CloudFront closes slow connections too, but AWS names no threshold, so the API doesn't rely on it.
- An instance that has never had an answer from the detector asks it for its rules version first, for one scan or history
  read after the other, 2 s each. If the detector takes the connections and stays silent from the instance's start on,
  many scans at once get their 503 after 42 to 72 s and the history waits for 43 s, not the 11 s from above; on AWS a wait
  of more than 60 s ends with a 504 from CloudFront or the load balancer. The health check goes on answering, and a
  detector that refuses connections gives 503 quickly.

## Assumptions

- **Input:** "a text file containing email content" is a raw email with headers (`.eml`) or just the body text. Body-only
  input skips the header-based checks and the result says so.
- **History of actions:** every scan is stored in PostgreSQL, shown in the UI and used as a signal ("this sender domain
  was flagged before"), with the poisoning rule above. The table stores only the time, the email's SHA-256, the sender
  domain, the verdict, the score, the signal ids with their weights, and who scanned it in which organisation: no
  addresses, subject or body.
- **AWS:** the submitted version's assumptions (two EC2 instances, RDS created before the demo, public access through
  CloudFront behind Basic auth, one region, no paid add-ons, which bonuses were done) are in its README, at the tag
  `submission`.

## Limitations

- The detector is rule-based: a well-written phishing email with no technical tells (clean domain, no links or attachments,
  neutral wording) scores low. On public data, without the era-biased signals, it catches about 21 % of phishing at the
  phishing level and 56 % at "suspicious", flagging 1-1.5 % of legitimate mail as suspicious (see Evaluation).
- Some weights are tuned on public corpora whose legitimate mail is from 2002 and mostly personal or mailing-list mail;
  the modern legitimate set is a technical mailing list. Modern transactional mail ("Dear customer", payment updates,
  password resets, HTML buttons) is underrepresented in both, so expect more false positives on it. The others are set by hand.
- Valkey holds one small cache, **the email's own analysis** (`static:<organisation>:<rules version>:<sha256>`, 1 hour);
  the organisation is in the key, so `cached` never tells that somebody elsewhere scanned the same mail. It saves
  little. Measured in the container, the analysis takes 3 ms at the median and 14 ms at the 95th percentile on corpus
  mail (15 synthetic samples: 1.7 / 4.3 ms); a cache read in compose takes 0.07 ms. Byte-identical repeats are rare too:
  the mails of one campaign differ in recipient, links and tracking ids, so each has its own SHA-256. It is the pattern
  a slower detector (URL reputation, a model) would need. On the submitted version under load, a repeated scan saved
  8-13 ms on the server. A test runs the same sequence of scans with and without Valkey and expects the same verdicts.
- Links wrapped by a mail gateway's link protection are unwrapped statically (Microsoft Safe Links: the `url` parameter;
  Proofpoint URL Defense v2 and v3: their own encoding) and every link check runs on the real target. Mimecast-protected
  links carry the target in an opaque token and can't be unwrapped offline; they are judged as links to Mimecast.
- Without the full Public Suffix List, the registrable domain is "the last two labels", plus a short list of
  two-label suffixes such as `co.uk` and `co.il`.
- Lookalike detection only protects the brands listed in `phishing_detector/data/brands.txt`; the TLD and shortener lists are hand-picked.
- Links are judged from their text only (never fetched or resolved), so a clean-looking URL that redirects somewhere bad is not caught.
- The `auth.*` signals read `Authentication-Results` as it stands in the file; the detector can't tell which server wrote
  it. They count for that mail only, never for the sender domain's later mail.

## Data sets

- `samples/`: fifteen synthetic samples written for this project (13 emails with headers, 2 body-only texts), using reserved names only
  ([RFC 2606](https://www.rfc-editor.org/rfc/rfc2606) domains such as `example.com` and `.test`,
  [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) documentation addresses) and placeholder attachment bytes.
  `tests/test_samples.py` pins the expected verdict of each.
- Phishing for the evaluation: [Nazario phishing corpus](https://monkey.org/~jose/phishing/) by Jose Nazario,
  files `phishing-2023`, `phishing-2024`, `phishing-2025` (1303 messages), license CC BY 4.0.
- Legitimate mail for the evaluation: [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/),
  `20030228_easy_ham`, `easy_ham_2` and `hard_ham` (4150 messages, 2002-2003); no formal license,
  "Copyright for the text in the messages remains with the original senders".
- Modern legitimate mail for the evaluation: the public [users@tomcat.apache.org archive](https://lists.apache.org/list.html?users@tomcat.apache.org),
  22 monthly mbox files, 2024-01 to 2025-10 (2843 messages); public under the
  [Apache public forum archive policy](https://www.apache.org/foundation/public-archives.html), no reuse license,
  copyright stays with the senders.
- There is no public corpus of modern personal and transactional mail with full headers, so two proxies are used,
  each with its own bias: ham-2002 is old (no Authentication-Results, little HTML), ham-2024 is modern but a technical
  mailing list (plain-text questions and answers, hardly any marketing or transactional mail). Weights are tuned on
  ham-2002 only; ham-2024 is reported separately.
- None of the corpora is in this repository: `scripts/fetch_datasets.py` downloads them into a Docker volume and checks pinned SHA-256 values.
  The Apache archive builds each mbox on request, so a later download can differ in bytes (for example if a message was
  removed from the archive); the script then prints the mismatch and both message counts and keeps going, and the
  numbers may differ slightly from the ones below.
  Only aggregate results are published ([docs/evaluation.md](docs/evaluation.md)).

## Evaluation

The detector was measured on the public corpora above; full results and method in [docs/evaluation.md](docs/evaluation.md).
On the held-out test split (379 phishing, 1250 ham-2002, 868 ham-2024), without the signals that only tell the corpora's
eras apart (second test run, after a recall iteration on dev; the first run is in the evaluation document too):

| Flagged at | Precision | Recall | False positives, ham-2002 | False positives, ham-2024 |
|---|---|---|---|---|
| phishing (score ≥ 50) | 0.987 | 0.206 | 0.1 % | 0.0 % |
| suspicious or worse (score ≥ 25) | 0.918 | 0.559 | 1.5 % | 1.0 % |

With all signals counted, recall is 0.404 at ≥ 50 and 0.760 at ≥ 25 (false positives 1.6 % and 1.4 % at ≥ 25).

When it says phishing it is nearly always right; "suspicious" catches more than half.

**Working threshold: ≥ 25.** "Suspicious" means "don't trust this mail before checking it another way"; ≥ 50 ("phishing")
is the high-confidence verdict. **Overfitting check:** one tuning parameter, picked on dev only, and dev and test agree
(at ≥ 25 without era signals, recall 0.560 on dev and 0.559 on test; ham-2002 false positives 1.8 % and 1.5 %).
Two anti-evasion changes made after test run 2 moved the dev metrics by at most 0.4 points, so the test split was not run again.
The later fixes for damaged and crafted mail were not measured on the corpora. On 6,000 generated ordinary mails and the
samples they changed no finding.
The tuning ham is from 2002 and the phishing from 2023-2025, so signals that depend on the era (all `auth.*`, punycode,
new TLDs, URL shorteners, free hosting, redirects, buttons, HTML tricks) were left out of the tuning and of the headline
numbers and keep small hand-set weights. On modern legitimate mail (ham-2024) none of the `auth.*` failures fired.
The weights marked `tuned` in [`scoring.py`](phishing_detector/scoring.py) come from a one-parameter rule on the dev split
(weight = k x ln of how much more often a signal fires in phishing), explained in the evaluation document.

**Reproduce it** (Docker; the corpora go into a named volume, never onto the host filesystem;
the repository is mounted read-only; only the download step has network access):

```bash
docker volume create phishdet-corpora
IMAGE=python:3.13.17-slim@sha256:d98cc29d3266e535dd9da1099688d9cb3ca4753813571e071763d17725460962

# 1. Download and verify the 28 files, about 82 MB (network on).
docker run --rm --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  -v "$(pwd):/src:ro" -v phishdet-corpora:/data \
  $IMAGE python -I -B /src/scripts/fetch_datasets.py --dest /data

# 2. Evaluate (no network, unprivileged user, data read-only); --split dev or test.
docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  --user 65534:65534 -v "$(pwd):/src:ro" -v phishdet-corpora:/data:ro \
  $IMAGE python -I -B /src/scripts/evaluate.py --data /data --split test
```

Run it from the repository root (in Git Bash on Windows, set `MSYS_NO_PATHCONV=1` first).
The report goes to standard output; it contains only counts, metrics and signal ids.

## The history query

Each scan asks for the earlier trusted phishing flags of its sender domain. On the submitted version under load, the
first form of that count read every phishing row of the domain, so each scan got slower as the table grew, until the
database was the limit ("The submitted version" has the numbers).

- **The poisoning rule is a column PostgreSQL computes itself:**
  `trusted boolean GENERATED ALWAYS AS (signals @> '[{"id":"sender.lookalike_domain"}]' AND score >= 50 AND NOT signals @> '[{"id":"history.domain_flagged"}]') STORED`
  (migration V4). Every writer fills it, so the API needs no copy of the rule.
- **One partial index holds only the rows the check can count.** The check reads at most 5 of them and never the table
  (an index-only scan): it only needs to know that some exist.

| Query | Index | Why |
|---|---|---|
| History check: `WHERE org = $1 AND sender_domain = $2 AND verdict = 'phishing' AND trusted AND email_sha256 <> $3 ORDER BY email_sha256 LIMIT 5` | `scans_org_flags`: `(org, sender_domain, email_sha256) WHERE verdict = 'phishing' AND trusted` | At most 5 index entries, whatever the table size. The query repeats the index's condition word for word, so the planner can use it, and only this index returns rows in that order (see the lesson below). |
| Latest scans (`/api/history`): `WHERE org = $1 ORDER BY id DESC LIMIT n`, for one person also `AND login = $2` | `scans_org_latest`: `(org, id)`; `scans_login_latest`: `(org, login, id)`, read backwards | A small organisation's or a quiet person's latest rows are found without reading everybody else's; for an organisation with most of the rows the planner reads the primary key backwards instead. |
| Insert a scan | the primary key and the two indexes above; the partial index only for a trusted phishing row | Three entries for every row. |

**Campaigns.** A campaign is one hot domain: thousands of phishing scans from the same sender within hours. That was
the worst case for the first count, which read all of them on every scan. Now a hot domain costs the same as a quiet
one: the first 5 entries end the lookup. A spoofed domain (phishing but never trusted) has no entries at all.

**A lesson about the planner.** The first version of the index-only query (`... LIMIT 5`, no `ORDER BY`, index
`(sender_domain) INCLUDE (email_sha256)`) passed its local plan test, but on RDS it ran as a sequential scan. The
planner treats the domain, the verdict and `trusted` as independent; with `trusted` common, it expected thousands of
matches for a domain that had none, and a sequential scan that stops after 5 rows looked cheap. The local test had
missed it: its quiet domains had no trusted rows, and it ran `VACUUM ANALYZE` first, which makes an index-only scan
look cheap. Extended statistics and `ORDER BY id DESC` each moved the problem to another domain. **The fix is the
query's shape:** `email_sha256` is in the index key and the query orders by it, so only this index can return the rows
in that order and stop after 5; any other plan has to read and sort every match, whatever the statistics say.
**The plan test** (`PostgresIT`) makes `trusted` common (20,000 rows of a lookalike campaign after 20,000 others) and
checks the plans for a hot, a spoofed, a quiet and an unknown domain, with an empty visibility map and after `VACUUM`,
for the custom plans and for the generic plan of a prepared statement.

**Next steps:** a retention policy for scans (the check only needs recent history), or monthly partitions so old scans
are dropped a partition at a time.

## The submitted version

The version submitted for the assignment on 2026-11-08 is the tag [`submission`](../../tree/submission). Its README and
`docs/simple_run.md` describe how to deploy, use, monitor and tear it down, with the cost table and the scanner
findings. A Flask app (UI and API, gunicorn with 2 workers × 4 threads) ran in Docker on 2 to 4 t3.micro
EC2 instances in an Auto Scaling group behind an Application Load Balancer and CloudFront, with RDS PostgreSQL 18,
ElastiCache Valkey 8.2, a NAT gateway, a CloudWatch dashboard and six alarms, all from two Terraform stacks. It is not
deployed any more. To run it, clone the tag into a folder of its own and follow its README, with this stack stopped:
both use port 8000.

Measured on it in eu-north-1, 2026-11-05 to 2026-11-07:

| What | Result |
|---|---|
| Cost while deployed | about $3.5-3.7 a day at on-demand prices; the NAT gateway, the load balancer and their public IPv4 addresses about $2 of it |
| First deployment | the foundation stack about 11 minutes (RDS and ElastiCache); the app stack two healthy targets after 3 min 20 s |
| Rollouts and a rollback | instance refresh in 4-5 minutes, no failed request in 4 runs, scanned every 2 s |
| One instance stopped | 502 for 18 s, a replacement started after 48 s, two healthy targets again after about 2.5 minutes |
| Load, 2 instances, 50 concurrent requests | 297 requests/s, client p95 246 ms, no errors, RDS CPU 20 %; 52 requests/s before the connection pool, the threads and the history query fix |
| Scale-out under that load | 2 to 4 instances, 268-437 requests/s on 4 |
| History check at 1.5 million rows | 125 ms with the first count, 0.012 ms with the index-only query (local benchmark) |

Two findings stayed open. Under the synthetic load (about 300 inserts a second), each automatic ANALYZE of `scans`
stopped every request for 2 to 52 s, several times in ten minutes; why one ANALYZE stalls everything was not proven.
And a review after the submission found the slow inputs and the history poisoning that "Known limitations before
production" describes.

Screenshots of the deployed stack, taken on 2026-11-07 (account numbers and ARNs are blurred):

**The dashboard `phishdet-overview` during the drill:** one target unhealthy, a replacement, two healthy targets again.

![The dashboard during the drill](docs/screenshots/03-dashboard.png)

**The alarm `phishdet-unhealthy-hosts` and its history:** OK, ALARM, OK, each with its notice sent.

![The alarm and its history](docs/screenshots/06-alarm-unhealthy-hosts.png)

**The instance refresh history:** a rollout, a rollback and the rollout again, each without a failed request.

![The instance refresh history](docs/screenshots/09-asg-instance-refresh.png)

**The saved Logs Insights query `phishdet/scans-by-verdict`:** the counts are smoke tests and the drill and rollout
watches on the synthetic samples, not real traffic.

![The Logs Insights query](docs/screenshots/10-logs-insights-scans-by-verdict.png)

The other nine are in [docs/screenshots/](docs/screenshots/): the UI's scan result, the Basic-auth prompt, the
dashboard's latest-events table, the targets during and after the drill, the alarm mails, the Auto Scaling activity,
the ECR scan and the log groups.

In the Flyway migrations V1-V4, `webapp/...` names the submitted version's files, at the tag.

## Next steps

- A second factor for the sign-in, which also ends the lock-out by somebody who only knows a name.
- The Gmail add-on (the assignment's bonus): an Apps Script add-on that sends the open message's source to `/api/scan`
  and shows the verdict and indicators in the side panel.
- Detector, beyond static rules:
  - URL reputation for links that no rule flags ([Google Safe Browsing](https://developers.google.com/safe-browsing),
    [URLhaus](https://urlhaus.abuse.ch/)), sending only the URL, never the email;
  - domain age from [RDAP](https://about.rdap.org/): phishing domains are often days old;
  - resolve Mimecast-protected links (opaque token, needs Mimecast's API) to check their real target;
  - machine learning on modern labelled data (phishing and legitimate mail of the same era, with headers),
    starting with logistic regression over these same rules so each rule keeps one readable weight.
- AWS: `infra/` is the target design; [docs/aws_target.md](docs/aws_target.md) has the order of work and what is
  still uncertain.
