# Phishing detector on AWS

A rule-based email phishing detector (command line and web UI) and the Terraform that deploys it on AWS:
two EC2 instances behind an Application Load Balancer, with scan history in Amazon RDS.

To run it step by step, from a fresh clone to cleanup, follow [docs/simple_run.md](docs/simple_run.md). This README
is the reference behind those steps.

**Phase 1 of the triage service**: the same app as a Spring Boot API with a React UI, and the detector as an internal
Python service, run locally with docker compose. It behaves like today's Flask app, which stays as the yardstick until
parity is accepted; the differences are listed and intended (see "Phase 1: the triage service" under Architecture, and
Assumptions). The Terraform in `terraform/` is unchanged and still describes the Flask app; nothing is deployed at the
moment, and moving the new stack to AWS is separate work. The submitted version, before phase 1, is the tag `submission`.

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
| History | Earlier phishing verdicts for the same sender domain (web app only, see below). |

**Score and verdict.** The score is the sum of the indicator weights, capped at 100:
`phishing` from 50, `suspicious` from 25, `likely_legitimate` below 25.

**Safety.** Emails are treated as hostile data: links are parsed as text and never fetched or resolved,
HTML is never rendered, and attachment payloads are never decoded (a test asserts it).
Evidence shows domains, defanged URLs (`hxxp://evil[.]example/login`), matched phrases and attachment names,
never full email addresses or the subject.

**History without poisoning.** An earlier phishing verdict counts against a sender domain only if the domain is itself a
lookalike of a brand's. An ordinary domain is never flagged: an uploaded file doesn't prove who sent it, also when it
says that DMARC passed, so anyone could put a bank's address in the From line of a phishing mail and make the bank's
real mail look suspicious afterwards. The scan must also reach the phishing score (50) by itself: a verdict raised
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
  user(["Browser"])

  subgraph aws["AWS, eu-north-1"]
    cf["CloudFront<br/>HTTPS, no caching"]

    subgraph vpc["VPC, two Availability Zones"]
      subgraph pub["Public subnets"]
        alb["Application Load Balancer"]
        nat["NAT gateway"]
      end
      subgraph appnet["Private app subnets"]
        subgraph inst["EC2 Auto Scaling group: 2-4 × t3.micro, scales on requests per target"]
          host["Amazon Linux 2023 host<br/>Docker, CloudWatch agent"]
          subgraph ctr["Docker container"]
            app["gunicorn gthread<br/>2 workers × 4 threads<br/>Flask app, Basic auth"]
            pool["psycopg pool<br/>up to 4 connections per worker"]
          end
        end
      end
      subgraph datanet["Private data subnets, no route out"]
        rds[("RDS PostgreSQL 18<br/>db.t4g.micro, single-AZ")]
        valkey[("ElastiCache Valkey 8.2<br/>one cache.t4g.micro node")]
      end
      s3ep["S3 gateway endpoint"]
    end

    subgraph svc["Regional services"]
      ecr["ECR<br/>app image"]
      sm["Secrets Manager<br/>Basic-auth secret, RDS password"]
    end

    subgraph mon["Monitoring"]
      cwl["CloudWatch Logs"]
      alarms["CloudWatch alarms"]
      dash["CloudWatch dashboard"]
      sns["SNS topic"]
    end
  end

  user -->|"HTTPS, Basic auth"| cf
  cf -->|"HTTP :80, only the CloudFront prefix list"| alb
  alb -->|"HTTP :8000, only from the ALB; health check /healthz"| app
  app --> pool
  pool -->|"TLS :5432"| rds
  app -->|"TLS :6379"| valkey
  host -->|"HTTPS :443"| nat
  nat -->|"pull image by digest"| ecr
  nat -->|"read secrets"| sm
  host -->|"image layers"| s3ep

  host -.->|"awslogs, CloudWatch agent"| cwl
  cwl -.->|"metric filters"| alarms
  alb -.->|"metrics"| alarms
  alarms -.->|"ALARM and OK"| sns
  cwl -.->|"logs, metrics"| dash
```

- **CloudFront:** HTTPS for viewers with the default `*.cloudfront.net` certificate; caching is off. It reaches the load
  balancer over HTTP, because without a domain there is no certificate for the load balancer.
- **Application Load Balancer:** in the public subnets. It accepts only CloudFront's origin-facing prefix list, checks
  `/healthz` on every instance every 15 s, and writes access logs to S3.
- **Auto Scaling group:** 2 to 4 t3.micro instances in the private app subnets of two Availability Zones. Instance refresh
  rolls out a new image; target tracking on requests per instance adds instances under load.
- **Host:** Amazon Linux 2023. systemd runs the container and restarts it; the CloudWatch agent sends memory, disk and
  the boot log; the SSM agent gives shell access without SSH.
- **Container:** gunicorn with 2 workers × 4 threads serves the Flask app (UI and API) behind Basic auth. Read-only root
  filesystem, no Linux capabilities.
- **Connection pool:** psycopg_pool, up to 4 connections per worker, opened after gunicorn forks; replaces connections
  the database dropped.
- **RDS PostgreSQL 18:** the scan history (table `scans`). TLS is required. Single-AZ, in the data subnets.
- **ElastiCache Valkey 8.2:** two small caches, the email's analysis and the domain marks. TLS, one node.
- **NAT gateway:** outbound HTTPS for the instances (ECR, Secrets Manager, CloudWatch). One, in the first zone.
- **S3 gateway endpoint:** image layers and Amazon Linux packages come from S3 without going through the NAT gateway.
  It costs nothing.
- **ECR:** the app image. Tags are immutable, every push is scanned, and the instances pull by digest.
- **Secrets Manager:** the Basic-auth credentials (set by the operator) and the RDS-managed database password.
- **CloudWatch Logs:** app JSON lines (awslogs), boot logs, PostgreSQL and Valkey logs, VPC flow logs; kept 7 days.
- **CloudWatch alarms and dashboard:** six alarms with OK notices, fed by load balancer, EC2 and RDS metrics and by
  metric filters on the app log; the dashboard `phishdet-overview` shows the same.
- **SNS topic:** e-mails the ALARM and OK notices.

Two Terraform stacks: `terraform/foundation` holds what is slow to create or keeps data (network, security groups,
RDS, Valkey, ECR, the Basic-auth secret, flow logs); `terraform/app` holds the rest and is applied and destroyed on its
own. Security groups reference each other instead of address ranges, the data-tier groups have no outbound rules, and
the data subnets have no route out of the VPC.

**One scan in the app** (`webapp/__init__.py`, `webapp/storage.py`):

```mermaid
flowchart LR
  req(["POST /api/scan"]) --> static{"Analysis cached?<br/>Valkey static:#lt;rules_version#gt;:#lt;sha256#gt;"}
  static -->|"miss"| analyze["Parse the email, run the rules<br/>headers, sender, links, wording, attachments"]
  analyze -.->|"save for 1 h, unless the history is down"| static
  static -->|"hit"| mark{"Domain flagged?<br/>Valkey flag:#lt;rules_version#gt;:#lt;domain#gt;"}
  analyze --> mark
  mark -->|"no mark"| query[("RDS: up to 5 trusted flags<br/>index-only scan")]
  query -->|"restore the mark if found"| score
  mark -->|"mark found"| score["Score and verdict<br/>sum of weights, capped at 100"]
  score --> insert[("RDS: INSERT INTO scans")]
  insert -->|"after the commit, trusted flags only"| remember["Valkey: add the email to the domain's mark"]
  insert --> resp(["JSON result"])
```

### Phase 1: the triage service (local)

```mermaid
flowchart LR
  user(["Browser, smoke_test.py, load_test.py"])
  subgraph stack["docker compose, project phishdet-triage"]
    api["api: Spring Boot 4.2, Java 25<br/>Basic auth, /api/*, /healthz, the React UI"]
    subgraph backend["network backend: internal, no route out"]
      det["detector: phishing_detector<br/>gunicorn, 4 sync workers, 10 s timeout"]
      db[("db: PostgreSQL 18<br/>volume phishdet-triage_pgdata")]
      cache[("cache: Valkey 8")]
      mig["migrate: Flyway, once, as the owner"]
    end
  end
  user -- "127.0.0.1:8000, the only published port" --> api
  api -- "/internal/v1, HTTP/1.1" --> det
  api -- "phishdet_app: SELECT, INSERT" --> db
  api --> cache
  mig --> db
```

- **One source per concern.** Python keeps the parsing, the checks, the weights, the thresholds, the cautious verdict,
  the trusted signals and `rules_version`; Java keeps HTTP, auth, the database, the cache and the logs, and passes the
  detector's JSON through untouched. The detector service has two calls, because the API needs the sender domain
  before it can read the history: `POST /internal/v1/analysis` (the raw bytes → the email's own analysis, cacheable by
  its SHA-256) and `POST /internal/v1/verdict` (that analysis plus the history fact → the result). A rules version
  that changed between the two calls (a rollout) gives 409 and the scan is redone once.
- **A scan** follows today's steps one by one (`webapp/__init__.py:166-208`): the cached analysis or a new one, the
  history check through the reputation marks in Valkey and then PostgreSQL, the verdict, the analysis cached unless the
  history was unavailable, the row recorded in one autocommitted statement, and the mark written after the commit.
  No retries on a timeout or a 5xx: a hostile input would cost twice. The detector being down or stuck gives 503
  within about 11 s; its sync workers are killed after 10 s, so one slow input stalls one process, not the service.
- **Bounded waits.** PostgreSQL: a connection within 3 s, statements 3 s, the socket 5 s; Valkey: 1 s, and after one
  failure a scan skips the cache for the rest of its steps. A database outage gives the cautious verdict in about
  6 s; the Flask app waited more than 30 s with the database paused (measured; there it has no statement timeout).
  Both are intended differences (15 and 16 under Assumptions).
- **The schema belongs to the migrate job** (Flyway, V1-V4), which runs as the owner before the API starts; the API
  never runs DDL and logs in as `phishdet_app`. The `trusted` column is computed by PostgreSQL, so the API needs no
  poisoning rule of its own. The one copy in Java is in `MemoryScanStore`, the history for runs without a database.
- **Forms are read as Werkzeug reads them.** The API has its own multipart parser
  (`backend/src/main/java/phishdet/web/multipart/`), ported from Werkzeug 3.1.9 under its BSD-3-Clause licence
  (`THIRD_PARTY.md` holds the notice, the licence text and the list of ported files), instead of Tomcat's: the bytes a
  form is decoded from decide the email's SHA-256, its cache key and its history row, and Tomcat reads malformed forms
  differently (a part without `Content-Disposition`, lone CR or LF line breaks). A case file made by the real Werkzeug
  checks the port.
- **HTTP hardening as today, plus:** request ids are kept only when they look like ids; a cross-site browser write
  (`Sec-Fetch-Site` cross-site or same-site, or a foreign `Origin`) gets 403; every error the app answers is JSON (some
  malformed requests never reach it: Tomcat refuses them with its own 400 page). Auth checks both the user name and the
  password, always both, in constant time.
- **Logs** are JSON lines with today's event names and fields, plus `ts` and `level`; framework lines are
  `event: spring` and keep only the error's class name on warnings and errors.

### The AWS target for the triage service

`infra/` describes in Terraform how the triage service would run on AWS: private Fargate tasks in three zones behind
CloudFront, a web firewall and an internal load balancer; a Multi-AZ database and cache; separate roles; an audit trail;
sign-in roles for CI, which no workflow uses yet. It is **written, and checked with scanners and mocked tests only; it was never applied**.
[docs/aws_target.md](docs/aws_target.md) has the reasons, the order of work, the estimated cost, and what is left out or
uncertain.

## Repository layout

| Path | What |
|---|---|
| `phishing_detector/` | The detector: parser, rule checks (`checks/`), weights and verdict (`scoring.py`), brand and TLD lists (`data/`), command line (`python -m phishing_detector`). Standard library only. |
| `webapp/` | The Flask app: routes and logging (`__init__.py`), PostgreSQL history, Valkey caches and the migration (`storage.py`), secrets and the connection pool (`credentials.py`), gunicorn settings, the static UI. |
| `samples/` | Fifteen synthetic samples (13 emails with headers, 2 body-only texts). |
| `tests/` | pytest; the PostgreSQL tests run when `TEST_DATABASE_URL` is set. |
| `scripts/` | `build_push.sh` (image), `smoke_test.py` (checks and rollout watch), `load_test.py`, `history_query_bench.py`, `fetch_datasets.py` and `evaluate.py` (evaluation), `lock_requirements.py`. |
| `terraform/foundation/` | Network, security groups, RDS, Valkey, ECR, the Basic-auth secret, flow logs. |
| `terraform/app/` | NAT gateway, ALB, CloudFront, launch template and Auto Scaling group, scaling policy, logs, alarms, dashboard. |
| `infra/` | The target AWS design for the triage service, as code only: checked with scanners and mocks, never applied. |
| `docs/` | `simple_run.md` (the step-by-step run), `aws_target.md` (the design in `infra/`), `evaluation.md` and the screenshots. |
| `Dockerfile`, `requirements*.txt`, `requirements.lock` | The Flask app's image (the one the Terraform deploys; `legacy` in the tests). |
| `backend/` | Phase 1: the Spring Boot API (Java 25, Gradle with locked and verified dependencies), its Flyway migrations, unit and integration tests, and `Dockerfile` (UI, dependencies, tests, jar, JRE runtime). |
| `frontend/` | Phase 1: the React UI (Vite, TypeScript, Tailwind), built into the API's image; `src/api/fixtures` are API responses the contract suite recorded. |
| `detector_service/` | Phase 1: `phishing_detector` as an internal HTTP service for the API (Flask on gunicorn), its image and hash lock. |
| `contract_tests/` | Phase 1: the black-box HTTP suite run against the Flask app and the API, the differential, shared-state and fault runs, the log check, `allowed_differences.md`. |
| `db/init/` | Phase 1: creates the API's database login when the compose volume is new. |
| `docker-compose.yml` | Phase 1: the local stack (project `phishdet-triage`): api, migrate, detector, db, cache. |
| `compose.test.yml`, `tests.Dockerfile` | Phase 1: the test stacks (project `phishdet-test`) and the Python test runner image, driven by `scripts/contract.sh`. |
| `scripts/contract.sh`, `ci_local.sh`, `ci_image_check.sh`, `check_repo.py`, `check_release_age.py`, `tf_check.sh` | Phase 1: the parity runs, the CI jobs as local commands, the image check, the repository rules, the 7-day rule, the checks of `infra/`. |
| `THIRD_PARTY.md` | Code ported from another project (Werkzeug's form parser), with its licence. |
| `.github/workflows/ci.yml` | CI. |

## Run locally

The shell blocks in this README are bash (Git Bash on Windows). On macOS, start `bash` first: in the default zsh, a
`#` comment at the end of a typed or pasted line is not a comment (option `INTERACTIVE_COMMENTS` is off) and becomes
arguments of the command.

### Python environment (Python 3.13)

```bash
python3.13 -m venv .venv                  # Windows: py -3.13 -m venv .venv
source .venv/bin/activate                 # Windows: source .venv/Scripts/activate
pip install --require-hashes -r requirements.lock -r requirements-dev.lock
```

Install the two files together. On Windows, pytest also needs `colorama` and psycopg needs `tzdata`, and only
`requirements-dev.lock` pins them, with the marker `sys_platform == "win32"`, so other platforms skip them. In hash mode
pip refuses a dependency that isn't pinned, so `requirements.lock` alone doesn't install on Windows. This locked install
has not been run on a Windows host yet: the two Windows lines were checked only in a Linux container, where a test
reads every locked package's Windows dependencies (`tests/test_windows_lock.py`).

`python` in the commands below is this environment's (the `python3` that comes with macOS may be an older version).

### Command line (no dependencies)

```bash
python -m phishing_detector scan samples/phishing_lookalike_sender.eml
python -m phishing_detector scan samples/plain_phishing.txt --json
```

### The triage service with docker compose (the main local path)

The API with its UI, the detector service, a one-shot migration job, PostgreSQL 18 and Valkey 8. Every image is pinned
by digest, and every build and test runs in Docker: nothing is installed on the host but Docker.

```bash
cp .env.example .env        # then set your own POSTGRES_PASSWORD and APP_DB_PASSWORD (and BASIC_AUTH_* to turn on auth)
docker compose -p phishdet-triage -f "$(pwd)/docker-compose.yml" up -d --build --wait
docker compose -p phishdet-triage -f "$(pwd)/docker-compose.yml" ps -a   # migrate "exited (0)"; api, detector, db, cache healthy
```

The first build downloads the JDK, Node and Gradle with the locked dependencies (about 0.7 GB) and runs the UI checks
and the Java unit tests; later builds reuse the layers. Open http://127.0.0.1:8000: Scan (paste or upload), History
(the latest 100 scans, with filters) and Dashboard. Only `127.0.0.1:8000` is published; the database and the cache
are reachable only inside the stack (`docker compose -p phishdet-triage -f ... exec db sh -c 'psql -U "$POSTGRES_USER" phishdet'`).
Stop with `docker compose -p phishdet-triage -f "$(pwd)/docker-compose.yml" down`; `down -v` also deletes the local
database.

- **Always name the project and the file** (`-p phishdet-triage -f ...`). The project name is not `phishing-detector`,
  the one the submitted version (tag `submission`) uses, so this stack never shares containers or a volume with a clone
  of that version: its database is the volume `phishdet-triage_pgdata`, and the submitted version's
  `phishing-detector_db-data` is neither mounted nor migrated.
- **Two database logins.** `POSTGRES_USER` / `POSTGRES_PASSWORD` own the schema; only the `migrate` job uses them.
  The API logs in as `phishdet_app` with `APP_DB_PASSWORD` and may only read and add scan rows. The login is created
  when the volume is new (`db/init/10-app-login.sh`), so changing either password later needs `down -v` (and loses the
  local history), as with the submitted version's stack.
- **Without `DB_HOST`** the API keeps its history in memory; **without `CACHE_URL`** it caches nothing (same verdicts,
  slower); without `BASIC_AUTH_USER` and `BASIC_AUTH_PASSWORD` (both) auth is off, for local use only.

API, unchanged from the Flask app: `POST /api/scan` (multipart field `email`, or form field `text`) returns the result
as JSON plus `cached`; `GET /api/history?limit=20` (1 to 100); `GET /api/version` (app and rules version);
`GET /healthz` (no auth, exactly `{"status":"ok"}`).

```bash
curl -s -u "$BASIC_AUTH_USER:$BASIC_AUTH_PASSWORD" -F "email=@samples/phishing_spoofed_bank.eml" http://127.0.0.1:8000/api/scan
```

**Migrations (runbook).** The `migrate` service runs Flyway once as the owner before the API starts
(`docker compose ... up` does it). Each migration is idempotent. On a database made by the Flask app's own `migrate()`,
Flyway baselines at version 0: V1 and V2 change nothing; V3 adds the API's role and grants, and takes the right to
create temporary tables in the database away from PUBLIC; V4 gives the `trusted` column its current rule, for the old
rows too. V4 rewrites the table under an exclusive lock: 1 to 4 s for 200,000 rows and 5 to 12 s for a million,
depending on the load (PostgreSQL 18.4 in Docker; expect longer on RDS). Until it ends nothing can read or write the
history. If it can't get the lock within 5 s it fails, changes nothing, and can be run again. The Flask app makes the
same change itself when it starts: each of its 10 attempts gives up after 5 s, with 3 s between them, and if all fail
the app doesn't start and the table is unchanged. The version of the app before it keeps working on the new schema. If
you start the services one by one, run `migrate` before the new detector: otherwise a domain's mark in Valkey can be
made by the old rule, and it lasts 7 days. If a run is interrupted while building the index (V2), Flyway records it as
failed. Remove the failed entry, then run `migrate` again, which drops the invalid index and builds it anew:

```bash
docker compose -p phishdet-triage -f "$(pwd)/docker-compose.yml" exec db sh -c 'psql -U "$POSTGRES_USER" phishdet -c "DELETE FROM flyway_schema_history WHERE NOT success"'
docker compose -p phishdet-triage -f "$(pwd)/docker-compose.yml" run --rm migrate
```

Two jobs at once are safe: Flyway polls a session-level advisory lock, so the waiting one holds no snapshot that the
index build would wait for.

**Updating the dependency locks** (network on; each lock lists only releases at least 7 days old):

- Python: pip resolves each lock inside the Python image it was made with (pinned by digest, so the Python version and
  platform stay the same), using only releases at least 7 days old, and `scripts/lock_requirements.py` writes the lock
  from pip's report. The pip call and the script's options are in the script's docstring. From the repository root
  (`build/` is git-ignored; in Git Bash on Windows, set `MSYS_NO_PATHCONV=1` first):

  ```bash
  mkdir -p build
  PIP="pip install --dry-run --ignore-installed --uploaded-prior-to P7D --report /out/report.json"   # as in scripts/lock_requirements.py
  # requirements.lock (the Flask app's image), from requirements.txt:
  docker run --rm -v "$(pwd):/src:ro" -v "$(pwd)/build:/out" python:3.13.17-slim@sha256:d98cc29d3266e535dd9da1099688d9cb3ca4753813571e071763d17725460962 $PIP -r /src/requirements.txt
  python scripts/lock_requirements.py build/report.json > requirements.lock
  # requirements-dev.lock (the test tools), from pytest alone:
  docker run --rm -v "$(pwd):/src:ro" -v "$(pwd)/build:/out" python:3.13.18-slim@sha256:09a17cad02668ae61ece136b4fd36ac3849e14f670ebedb637ea3e15580525bc $PIP pytest==9.2.0
  python scripts/lock_requirements.py build/report.json "pytest==9.2.0" > requirements-dev.lock
  # its two Windows-only lines, resolved on their own and appended:
  docker run --rm -v "$(pwd):/src:ro" -v "$(pwd)/build:/out" python:3.13.18-slim@sha256:09a17cad02668ae61ece136b4fd36ac3849e14f670ebedb637ea3e15580525bc $PIP colorama tzdata
  python scripts/lock_requirements.py build/report.json "colorama tzdata" --marker 'sys_platform == "win32"' >> requirements-dev.lock
  ```

  The Windows-only lines, `colorama` and `tzdata` with the marker `sys_platform == "win32"`, need that separate
  resolve: pip evaluates markers on the machine that resolves, so a Linux resolve never lists them. The `--marker`
  option of `lock_requirements.py` marks each line. Written by hand in the committed lock: the note in parentheses on
  its first line, the blank line before the Windows lines and the one-line comment above them.
  `detector_service/requirements.lock` has no resolve of its own: it holds the `requirements.lock` entries of its eight
  packages, copied (a test checks they are equal).
- npm: `npm install --package-lock-only --allow-remote=all` inside the Node image of `backend/Dockerfile`'s `web` stage.
  `.npmrc` keeps `min-release-age=7`, no scripts and `allow-remote=none`; regenerating needs `--allow-remote=all` on
  that one command, because `@tailwindcss/oxide-wasm32-wasi` bundles its own packages. `npm ci` in the image build
  runs with `allow-remote=none`. After any regeneration, `python scripts/check_release_age.py frontend/package-lock.json`
  must pass: it fails on any package resolved from outside the npm registry or without a sha512 hash.
- Gradle: `./gradlew dependencies --write-locks` and `--write-verification-metadata sha256` inside the JDK image, then
  compare the new hashes with the checksum files on Maven Central before committing.
- `python scripts/check_release_age.py <locks>` checks the 7-day rule against the registries for every lock.

### The Flask app (the yardstick)

The Flask app (`webapp/`, root `Dockerfile`) is what the Terraform deploys. In phase 1 it runs locally only in the test
stacks, as `legacy`, with its own database and cache: the contract suite and the differential run compare it with the
API. To run it on its own, clone the submitted version into a folder of its own (`git clone --branch submission`, the
tag) and follow the README there, with this stack stopped: both use port 8000.

### Tests

```bash
python -m pytest -q          # in the environment above: tests/ only (pytest.ini)
```

- **Python** (`tests/`): the detector, the Flask app and the detector service. `TEST_DATABASE_URL` turns on the
  PostgreSQL tests. In Docker, with hash-locked packages and the PostgreSQL tests on: `bash scripts/contract.sh pytest`.
- **Java unit tests and the UI's checks** (TypeScript, ESLint, Vitest, the build): inside the API image's build,
  `docker build -f backend/Dockerfile --target build .` The `build` stage needs both the UI's `web` stage and the
  `test` stage, and stops before the runtime image; `--target test` alone runs only the Java unit tests.
- **Parity and integration** (`scripts/contract.sh`, the only caller of docker in these runs; nothing mounts the Docker
  socket): `legacy` and `java` run the contract suite, the differential run (each app from an empty database and cache,
  with Valkey and without), the shared-state run (both apps on one database and cache), the fault runs (database
  paused or stopped, cache paused or stopped, detector stopped, a slow input, the API stopped under load), smoke and the
  log checks; `java` also runs the Java integration tests against PostgreSQL and Valkey; `all` runs all of it;
  `load` runs `load_test.py` at 10 and 50 threads (local numbers, never comparable with AWS).
- **The CI jobs locally**: `bash scripts/ci_local.sh`. It needs Docker with buildx, Python 3.13 (as `python`, or set
  `PYTHON`), gitleaks v8.30.1 on `PATH`, `sha256sum` and `curl`; for `infra/` also terraform 1.17, tflint 0.65, checkov
  3.4.0 and the AWS provider that `terraform init` in `terraform/foundation` leaves on disk.

The tests were run on Linux (containers) and on Windows (Git Bash with Docker Desktop).

### CI

`.github/workflows/ci.yml` runs on every push to any branch and every pull request, with no AWS credentials:

- **tests**: Python from the hash-locked files, with a throwaway PostgreSQL service container, so the PostgreSQL tests run too;
- **images**: the API, the detector and the Flask app, each built as `scripts/build_push.sh` builds and started with the
  EC2 flags (read-only root, /tmp in memory, no capabilities, no privilege gain) and no database, cache or detector.
  EC2 passes no `--user`, so the image's own user must be 10001; `/healthz` must be exactly `{"status":"ok"}` and the
  container healthy (`scripts/ci_image_check.sh`);
- **backend**: the API image's `build` stage (`--target build`): the UI checks, the Java unit tests and the jar;
- **integration**: `scripts/contract.sh all`;
- **supply**: the repository rules (`scripts/check_repo.py`: every image pinned by digest, in Dockerfiles, compose files
  and the workflow; Actions by SHA; script modes; line endings; no references to private working notes, in the files
  and messages of every commit since main, and no number that could be an AWS account ID), the 7-day rule on every
  lock, the Gradle wrapper jar's checksum;
- **gitleaks** over the whole history (the official image, by digest);
- **infra**: the target design in `infra/`, through `scripts/tf_check.sh`: format, validate, tflint, checkov and
  `terraform test` with mocked providers, with no access to AWS;
- **terraform** and **checkov**, for `terraform/`, unchanged: `terraform fmt -check`, `init -backend=false` and
  `validate` in both roots, tflint with the pinned AWS ruleset; checkov on Python 3.12, the version its package
  supports.

Actions are pinned to commit SHAs. `scripts/ci_local.sh` runs the same commands locally, before a push, except the
`terraform` and `checkov` jobs and the tests that need git or the Java sources (the test image has neither). It proves the
commands it runs, not the workflow file or the runner's tools.

## Deploy to AWS

This deploys the Flask app. The phase 1 stack (the API, the UI and the detector service) runs locally only; taking it
to AWS is a separate track, and nothing in `terraform/` changes in phase 1.

The same steps one by one, with each command on its own, the expected output and the measured times:
[docs/simple_run.md](docs/simple_run.md).

**Prerequisites** (the versions we ran; Terraform and the provider version are enforced):

| Tool | Version | Used for |
|---|---|---|
| An AWS account and an AWS CLI v2 profile for it | CLI 2.39 | Every AWS step. A named profile with the credentials of an IAM user or role that may create these resources, not the root user. The steps call it `<profile>`; it goes into both `terraform.tfvars` files (`aws_profile`) and into `AWS_PROFILE` for the scripts. |
| Terraform | 1.17 (`~> 1.17`), AWS provider 6.71.0 | Both stacks. |
| Docker with buildx | Docker 29.6, buildx 0.35 | `scripts/build_push.sh` builds the image for linux/amd64, because t3 instances are x86_64. On Apple Silicon that build runs under Docker's emulation and is slower; an arm64 image would not start on the instances. |
| Python with the environment from "Run locally" | 3.13 | The smoke test (boto3). |
| git, curl, bash | bash 3.2 (macOS) is enough | `build_push.sh` tags the image with the commit. |

Everything runs in eu-north-1. Run the steps from the repository root, in bash (see "Run locally").

**Names.** Every resource name starts with `name_prefix` (set in `terraform/foundation/terraform.tfvars`, default
`phishdet`); the names in this README are the default ones. A second copy of both stacks in the same account needs only
another prefix: the app stack takes it from the foundation's state, and every resource also carries a `NamePrefix` tag.

**Order:** the foundation first, then the Basic-auth password, then the image and the app stack. The app stack reads
the foundation's Terraform state. Two steps are manual: setting the password (step 2) and confirming the SNS e-mail
subscription that AWS sends to `alarm_email` after step 3 (alarms reach you only after that).

### 1. Foundation (once, before the demo)

```bash
cd terraform/foundation
cp terraform.tfvars.example terraform.tfvars   # then edit it: profile, account ID, name_prefix
terraform init
terraform apply                                # review the plan, then confirm
cd ../..
```

`allowed_account_ids` makes Terraform refuse to run against any other account.
The apply took about 11 minutes in our test, mostly RDS and ElastiCache (about 10 minutes each, in parallel).

### 2. Basic-auth password for the web UI

Terraform creates the secret empty, so the password never appears in code, variables or Terraform state.
Set it from a shell; `read -rs` keeps it off the screen and out of the shell history. Type the password and press
Enter; nothing is shown. Don't use `"` or `\` in it.

```bash
SECRET=$(cd terraform/foundation && terraform output -raw auth_secret_name)   # <name_prefix>/basic-auth
read -rs PW
aws secretsmanager put-secret-value --profile <profile> --region eu-north-1 \
  --secret-id "$SECRET" \
  --secret-string "{\"username\":\"reviewer\",\"password\":\"$PW\"}"
unset PW
```

### 3. Image and app stack

```bash
AWS_PROFILE=<profile> AWS_REGION=eu-north-1 scripts/build_push.sh   # prints image_tag and image_digest
cd terraform/app
cp terraform.tfvars.example terraform.tfvars    # then edit it: profile, account, image_tag, image_digest, alarm_email
terraform init
terraform plan -out=app.tfplan
terraform apply app.tfplan
cd ../..
URL=$(cd terraform/app && terraform output -raw url)
SECRET=$(cd terraform/foundation && terraform output -raw auth_secret_name)
AWS_PROFILE=<profile> python scripts/smoke_test.py "$URL" --secret-id "$SECRET"
```

In our run, two healthy targets came about 3 minutes 20 seconds after the apply started (cloud-init takes about
85 seconds per instance). `scripts/smoke_test.py` reads the Basic-auth secret inside its own process and never prints it.

On an account that has never had an Auto Scaling group, AWS creates the `AWSServiceRoleForAutoScaling` service-linked role
during the first apply, and the first launches can fail with "Access denied when attempting to assume role" until it has
propagated. The group retries by itself a minute later, but Terraform marks it as tainted. Then run
`terraform untaint aws_autoscaling_group.app` and apply again; the role stays in the account afterwards.

**Rollout and rollback.** `build_push.sh` → new `image_tag` and `image_digest` in `terraform.tfvars` → plan → apply.
The new launch template version starts an instance refresh with `min_healthy_percentage = 100` and
`max_healthy_percentage = 200`: new instances are launched first and the old ones stopped only once the new ones are
healthy and warmed up, so the site never runs on fewer than two instances (with the default "terminate first", one
instance would carry all traffic for minutes, and a bad image would be found only after half the capacity was gone).
A rollback is the same path with the previous tag and digest. Both versions share Valkey: a cache entry one version
can't read counts as a miss (logged as `cache_decode_failed`), never as an error.

Measured on 2026-11-06 and 2026-11-07 with two t3.micro instances, `scripts/smoke_test.py --watch` scanning a sample every 2 seconds
through CloudFront the whole time:

| Change | Instance refresh | Both versions answering | Requests that were not 200 |
|---|---|---|---|
| rollout 4340dddf6d3d → ce067dbcc400 | 4 min 37 s | about 1.5 min | 0 |
| rollback ce067dbcc400 → 4340dddf6d3d | 5 min 14 s | about 1 min 50 s | 0 |
| rollout again → ce067dbcc400 | 4 min 9 s | about 50 s | 0 |
| rollout → d7263e177739 (2026-11-07) | 4 min 28 s | about 1 min | 0 |

`terraform apply` itself takes about 10 seconds; the refresh runs on after it. A first deployment of the app stack
(nothing running yet) reached two healthy targets 3 minutes 20 seconds after the apply started.

## Invoke

The address is `terraform output -raw url` in `terraform/app` (a `*.cloudfront.net` URL). Log in as `reviewer` with the
password from step 2.

- **UI:** open the URL, upload a file from `samples/` or paste an email's source, and look at "History of scans".
- **API with curl** (curl asks for the password, so it stays out of the shell history):

  ```bash
  URL=$(cd terraform/app && terraform output -raw url)
  SECRET=$(cd terraform/foundation && terraform output -raw auth_secret_name)   # for the smoke test below
  curl -s -u reviewer -F "email=@samples/phishing_spoofed_bank.eml" "$URL/api/scan"
  curl -s -u reviewer "$URL/api/history?limit=5"
  curl -s "$URL/healthz"                               # no auth; {"status": "ok"}
  ```

- **Smoke test:** `AWS_PROFILE=<profile> python scripts/smoke_test.py "$URL" --secret-id "$SECRET"` scans every
  sample, checks the verdicts, Basic auth, the cache and the history (it reads the password from Secrets Manager
  itself). With `--watch SECONDS` it scans every 2 seconds and reports every answer that isn't 200, for watching a
  rollout.

## Monitor

- **Dashboard** `phishdet-overview` (CloudWatch): healthy and unhealthy targets; instances in service, desired, and EC2 status
  checks; requests through the load balancer; answers by status (app 2xx, 4xx, 5xx, load balancer 5xx); response time
  p50 and p95; CPU; memory and disk from the CloudWatch agent; RDS CPU, connections and free storage; the app's failure
  events; and a table of the latest log events other than successful requests.
- **Logs:** the app writes one JSON line per request and per failure event (never email content) to
  `/phishdet/app`, one stream per instance; boot logs go to `/phishdet/cloud-init`. Successful health checks aren't logged.
  Metric filters count `history_read_failed`, `history_write_failed`, `cache_failed` and `cache_decode_failed`.
- **Saved Logs Insights queries:** `phishdet/errors-by-type`, `phishdet/scans-by-verdict`, `phishdet/scan-latency`.
- **Alarms** go to an SNS e-mail topic (the address is a Terraform variable; confirm the subscription mail), each with an
  OK notice when it recovers: unhealthy targets, 5xx answers (this includes 503 when the Basic-auth secret can't be read,
  while `/healthz` stays 200), app CPU, RDS CPU, RDS free storage, and history-store errors (scans then fall back to
  cautious verdicts).
- **Planned replacement vs sudden failure.** A rollout or rollback (instance refresh) had no failed request: an old
  instance is taken out of the load balancer first (deregistration, 30 s to finish requests in flight) and only then
  stopped. A sudden failure is different: until the health check notices it, the load balancer keeps sending part of
  the traffic to the dead instance and those requests get 502. With checks every 15 s and 2 failures to mark a target
  unhealthy, that window is up to about 30 s. The interval is a trade-off: shorter detects faster but marks a target
  unhealthy on a brief hiccup (a slow start, a garbage-collection pause) and adds check traffic; longer means a longer
  502 window. 15 s × 2 is kept.
- **Drill (measured 2026-11-07).** `systemctl stop phishdet` on one of the two instances (through SSM) while
  `smoke_test.py --watch` scanned every 2 seconds: 502 for 18 seconds (9 failed requests, about half of those sent in
  that window); the target was unhealthy after 21 s; the Auto Scaling group started a replacement after 48 s; two
  healthy targets again after about 2.5 minutes. The alarm mails (unhealthy targets, and 5xx) arrived 3–4 minutes after
  the failure, with OK mails 1–2 minutes later: load balancer metrics reach CloudWatch with a delay, so the alarms tell
  people what happened; the health check and the Auto Scaling group do the recovery.

The dashboard, target health, alarms, mails, Auto Scaling activity, a saved query and the log groups are in the
screenshots below (03-12).

## Tear down

```bash
cd terraform/app && terraform destroy
cd ../foundation && terraform destroy
cd ../..
```

The app stack goes first: it uses the foundation's network and security groups. With it go the ALB's log bucket
(emptied by Terraform), the alarms, the dashboard and the app log groups. The foundation's destroy removes the ECR
repository with its images (`force_delete`), the Basic-auth secret at once (`recovery_window_in_days = 0`) and RDS
without a final snapshot; RDS deletes its own password secret with the instance
([RDS docs](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html)). No step is manual.

The same prefix can be applied again after a destroy. Secrets Manager finishes deleting the Basic-auth secret in the
background, though, and advises a retry when a secret with the same name is created right after
([DeleteSecret](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DeleteSecret.html)); if the
foundation apply fails on that name, run it again a little later.

What stays: service-linked roles that AWS created on first use, such as `AWSServiceRoleForAutoScaling`; the local
Terraform state files (empty after the destroy); and anything set up by hand outside Terraform, such as an AWS Budgets
alert. To check that nothing of this copy is left, ask Terraform and the services themselves:

```bash
(cd terraform/app && terraform state list)          # nothing
(cd terraform/foundation && terraform state list)   # nothing
aws ec2 describe-instances --profile <profile> --region eu-north-1 --filters Name=tag:NamePrefix,Values=<name_prefix> --query 'Reservations[].Instances[].[InstanceId,State.Name]' --output text
aws ec2 describe-nat-gateways --profile <profile> --region eu-north-1 --filter Name=tag:NamePrefix,Values=<name_prefix> --query 'NatGateways[].[NatGatewayId,State]' --output text
aws ec2 describe-volumes --profile <profile> --region eu-north-1 --filters Name=tag:NamePrefix,Values=<name_prefix> --query 'Volumes[].[VolumeId,State]' --output text
```

Instances should be `terminated` (or no longer listed), NAT gateways `deleted`, and no volumes left.

Every resource that takes tags has `Project` and `NamePrefix`, so the tagging API can list one copy of the stacks:

```bash
aws resourcegroupstaggingapi get-resources --tag-filters Key=NamePrefix,Values=<name_prefix> \
  --profile <profile> --region eu-north-1 --query 'ResourceTagMappingList[].ResourceARN'
```

It lags well behind deletes, though. In our runs it still listed deleted resources 10 minutes after a destroy, and
two hours after another one it still listed two instances and the S3 gateway endpoint, although describe calls by
their IDs no longer found them. An entry there is a leftover only if the service itself still has it.

## Cost

On-demand prices for eu-north-1 (EU (Stockholm)), read on 2026-11-05 from the AWS Price List API. Pricing pages:
[EC2](https://aws.amazon.com/ec2/pricing/on-demand/), [VPC and public IPv4](https://aws.amazon.com/vpc/pricing/),
[ELB](https://aws.amazon.com/elasticloadbalancing/pricing/), [RDS](https://aws.amazon.com/rds/postgresql/pricing/),
[ElastiCache](https://aws.amazon.com/elasticache/pricing/), [Secrets Manager](https://aws.amazon.com/secrets-manager/pricing/),
[CloudWatch](https://aws.amazon.com/cloudwatch/pricing/). All rows down to Secrets Manager bill by the hour or the
month, also while nobody uses the app.

| Item | Per day |
|---|---|
| NAT gateway ($0.046 per hour) and its public IPv4 address ($0.005 per hour) | $1.22 |
| Application Load Balancer ($0.02394 per hour, plus load capacity units under traffic) and its 2 public IPv4 addresses | $0.81-1.00 |
| 2 × t3.micro ($0.0108 per hour each) and their 8 GB gp3 volumes | $0.56 |
| RDS db.t4g.micro ($0.016 per hour) and 20 GB of gp3 storage | $0.46 |
| ElastiCache cache.t4g.micro ($0.016 per hour) | $0.38 |
| Secrets Manager, 2 secrets | $0.03 |
| CloudWatch agent metrics, alarms, logs | about $0.05 |
| CloudFront, S3 log bucket, ECR storage | about $0 (CloudFront's always-free tier) |
| **Total** | **about $3.5-3.7**; the foundation alone about $0.88 |

On top of that: NAT data processing ($0.046 per GB) and CPU above the t3 baseline (below). The NAT gateway, the load
balancer and the public IPv4 addresses are the idle costs a stopped app doesn't save; destroying the app stack does.

- **CPU credits of the t3.micro instances: unlimited, set explicitly.** In standard mode a t3 gets no launch credits
  ([AWS docs](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/burstable-performance-instances-standard-mode-concepts.html)),
  so a new instance would boot at the 10 % baseline: the boot (Docker, the CloudWatch agent, the image pull) would not
  finish within the 180-second health-check grace period, and every rollout or replacement would be minutes slower.
  Unlimited mode costs extra only while an instance's average CPU stays above the baseline: surplus credits are billed
  per vCPU-hour ($0.05 in the AWS example for us-east-1), so the worst case, 100 % CPU around the clock, is about
  $2 per day per instance (2 vCPUs × 90 % above baseline × 24 h × $0.05). The `phishdet-app-cpu` alarm (above 80 % for
  10 minutes) and the AWS budget alert catch that long before it adds up.

## Security

- Nothing in the data tier is public: RDS has `publicly_accessible = false`, and RDS and Valkey sit in subnets without a route out of the VPC.
- Encryption at rest everywhere it is offered (RDS, Valkey, ECR, Secrets Manager, CloudWatch Logs), with AWS-managed keys.
  In transit: PostgreSQL requires TLS (`rds.force_ssl = 1`, set explicitly in the parameter group), and Valkey requires TLS.
- The RDS master password is generated by RDS and kept in Secrets Manager (`manage_master_user_password`); Terraform never sees it.
- Logging: VPC flow logs (all traffic), PostgreSQL logs including statements slower than 500 ms, and the Valkey slow log, each in CloudWatch Logs for 7 days.
  The log-delivery permission for the Valkey slow log is a Terraform-managed resource policy limited to that log group,
  so AWS does not create a broader one of its own that `terraform destroy` would leave behind.
- The ALB access-log bucket blocks all public access, lets only the ALB log-delivery service write under this account's prefix,
  and denies every request without TLS. That deny is the one place a policy uses `*` (all principals, all S3 actions): it only ever takes access away.
- The only IAM role in the foundation is for flow logs: it trusts `vpc-flow-logs.amazonaws.com` only for this account's flow logs and can write only to its log group.
- The app instances' role can pull only the app's ECR repository, read only the two app secrets (database and Basic auth),
  and write only to the two app log groups. Two statements use `*` because the API has no resource-level permissions:
  `ecr:GetAuthorizationToken`, and `cloudwatch:PutMetricData`, which is limited by condition to the `CWAgent` namespace.
  Session Manager access comes from the AWS-managed `AmazonSSMManagedInstanceCore` policy (no SSH, no open ports).
  Instances use IMDSv2 only, encrypted gp3 volumes and no public IP; the container gets only where the secrets are, never their values.
- Dependencies are pinned to exact versions, and each pinned version had been public for at least 7 days when it was pinned,
  so a broken or compromised release has time to be noticed and yanked before it reaches the image.
  The image installs from `requirements.lock`: every package, transitive ones included, pinned with the SHA-256 of
  each of its files and installed with `pip install --require-hashes` (wheels only). The lock is generated from
  `requirements.txt` by pip's resolver limited to releases at least 7 days old (`--uploaded-prior-to P7D`), and
  `scripts/lock_requirements.py` checks every release's age against PyPI again before writing it (see "Updating the
  dependency locks" under "Run locally").
- The web app: HTTP Basic auth on everything except `/healthz` (credentials from Secrets Manager, compared in constant
  time; if the secret can't be read, requests are refused); uploads over 1 MB get 413; responses carry
  `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. The page never renders email HTML: every value is set
  with `textContent`, and links are shown defanged, never as clickable links. The container runs as UID 10001 with a
  read-only root filesystem, no Linux capabilities and `no-new-privileges`. Logs are JSON lines with request ids,
  status, verdict and score only, never email content.
  The 7-day rule is for third-party packages and tools. The Docker base image (`python:3.13.18-slim`, pinned by digest)
  is decided by the ECR vulnerability scan instead: if a newer `python:3.13-slim` fixes HIGH or CRITICAL findings,
  the image moves to it (again pinned by digest) without waiting. That is how 3.13.18 was chosen a day after its release:
  it fixed the HIGH finding in `apt` that the scan reported on 3.13.17 (5 HIGH before, 4 after; MEDIUM 9, LOW 3 unchanged).
- Every push is scanned by ECR (basic scanning); `scripts/build_push.sh` waits for the result, prints the counts and
  stops on an incomplete scan or any CRITICAL finding. The instances run the image by digest (`repository@sha256:…`),
  so EC2 runs exactly the image that was scanned; the tag (the commit) is for people. HIGH findings accepted for now,
  the same four in every image on this base, including the one deployed last (tag f6caf343a30c):

  | CVE | Package (version) | Fix available? | Why accepted |
  |---|---|---|---|
  | CVE-2026-5435, CVE-2026-19499 | glibc (2.41-12+deb13u4) | No: Debian trixie and trixie-security have no newer package (checked 2026-11-06) | Nothing to upgrade to yet. Exposure is limited: non-root, read-only container without capabilities, private subnets, Basic auth in front. The CVE details were not analysed further |
  | CVE-2026-85091, CVE-2026-76844 | zlib (1.3.dfsg+really1.3.1-1) | No, same check | Same as above |

  Policy: rebuild and redeploy when Debian or a newer `python:3.13-slim` ships a fix; a CRITICAL finding blocks the push.
- Build attestations are off (`--provenance=false --sbom=false`). They were unsigned and nothing checked them, but they
  turned each push into an image index whose scan result sat on an untagged child manifest instead of the tagged image,
  and added two extra entries per push to the repository. Integrity comes from the digest deployment, immutable tags,
  hashed dependencies and the scan gate. Next step: signing (cosign with a KMS key, or AWS Signer/Notation) with the
  signature checked before `docker run`, and an SBOM as a separate artifact.

### Scanner findings that are not fixed

`terraform fmt`, `terraform validate`, tflint (with the AWS ruleset) and checkov run before every apply and in CI.
Each finding below is skipped in the code with an inline comment, for the reason given.

| Check | Resource | Why it is skipped |
|---|---|---|
| CKV_AWS_136, CKV_AWS_149, CKV_AWS_158, CKV_AWS_191 | ECR, Secrets Manager, CloudWatch log groups, ElastiCache | Encrypted at rest with AWS-managed keys. A customer-managed KMS key ($1/month plus a key policy) is a next step. |
| CKV_AWS_157 | RDS | Single-AZ to halve the database cost; the two-instance app tier is the highly available part. |
| CKV_AWS_353, CKV_AWS_118 | RDS | Performance Insights and enhanced monitoring are paid add-ons; the standard RDS metrics feed the dashboard. |
| CKV_AWS_161 | RDS | The app authenticates with the RDS-managed password from Secrets Manager; IAM database authentication is a next step. |
| CKV_AWS_293 | RDS | No deletion protection, so `terraform destroy` works at the end of the review. |
| CKV_AWS_31 | ElastiCache | TLS is on and only the app security group can connect; a Valkey AUTH token is a next step. |
| CKV2_AWS_50 | ElastiCache | One node on purpose: losing the cache only means re-scanning, so no replica or failover. |
| CKV_AWS_338 | CloudWatch log groups | 7-day retention is enough for a short-lived stack. |
| CKV2_AWS_57 | Secrets Manager (Basic auth) | The operator sets the password by hand; rotation would need a rotation Lambda. |
| CKV2_AWS_5 | ALB and app security groups | False positive across stacks: the groups are attached in the app stack. |
| CKV_AWS_260 | ALB ingress rule | False positive: the source is the CloudFront managed prefix list, not 0.0.0.0/0. |
| CKV_AWS_394 | Availability-zone data source | Only the first two zone names in sorted order are used; a new zone sorts after them. |
| tflint `aws_elasticache_replication_group_default_parameter_group` | ElastiCache | No cache parameter is changed, so the default parameter group is enough. |
| CKV_AWS_2, CKV_AWS_103, CKV2_AWS_20 | ALB listener | Without a domain there is no certificate for the ALB. Viewers get HTTPS from CloudFront (HTTP is redirected there); only CloudFront can reach the ALB. |
| CKV_AWS_174, CKV2_AWS_42 | CloudFront | The default `*.cloudfront.net` certificate doesn't allow a custom certificate or a higher minimum TLS version; that needs a domain. |
| CKV_AWS_68, CKV2_AWS_47, CKV2_AWS_28 | CloudFront, ALB | WAF is a paid add-on and not used; a next step. |
| CKV_AWS_86 | CloudFront | Caching is off, so every request reaches the ALB, whose access logs record it. |
| CKV_AWS_310 | CloudFront | One origin; availability comes from the ALB and the two instances behind it. |
| CKV_AWS_374 | CloudFront | Reviewers may be anywhere; Basic auth limits access instead of geography. |
| CKV_AWS_305 | CloudFront | The origin is an application that serves its own root path. |
| CKV_AWS_150 | ALB | No deletion protection, so `terraform destroy` works. |
| CKV_AWS_341 | Launch template | IMDS hop limit 2, so the container (one hop behind the Docker bridge) can get the instance role's credentials; IMDSv2 tokens are required. |
| CKV_AWS_378 | Target group | HTTP from the ALB to the instances, inside the VPC; TLS on this hop is a next step together with a domain. |
| CKV_AWS_145 | ALB log bucket | ALB access logs support only SSE-S3, not KMS. |
| CKV_AWS_18, CKV_AWS_21, CKV_AWS_144, CKV2_AWS_62 | ALB log bucket | It is the log bucket itself: no access log of it, no versioning or replica for 7-day logs, no event consumers. |

### Known limitations before production

The submitted version had two weaknesses, found in a review on 2026-11-08: a crafted email of a few dozen KB kept a
worker busy for half a minute or more, and one uploaded mail with a forged `Authentication-Results` header made a real
domain's later mail look suspicious. Both causes in our own code are fixed. This is what was done and what remains.
Uploading takes the Basic-auth password, but the mail itself can come from anyone: its sender can write it so and wait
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
  once hold all four processes: other scans then wait up to 10 s. The upload limit is 1 MB (pasted text: 500 KB). The
  Flask app has only gunicorn's 30 s timeout and no memory limit: a slow scan stops all four threads of its worker, and
  a `Subject` like the one above takes more than 1.2 GB at 200 KB, while a t3.micro has 1 GB.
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
    adds 20 points to its later mail and has no expiry: the mark in Valkey lasts 7 days, but it is rebuilt from
    PostgreSQL, where rows are never deleted. Deleting the domain's phishing rows there and its mark clears it.
  - An ordinary domain that really sends phishing, such as a hacked mailbox's, is not remembered.
  - While the history is unavailable, the verdict is raised for every sender domain, also for those that can't be flagged.
- *How to go further.* Receive the mail through a server we run and trust only the `Authentication-Results` header that this
  server writes ([RFC 8601, section 5](https://www.rfc-editor.org/rfc/rfc8601#section-5)), or check SPF, DKIM and DMARC
  ourselves; then flag any domain on reports from several independent senders, with an expiry.

## Assumptions

- **Input:** "a text file containing email content" is a raw email with headers (`.eml`) or just the body text. Body-only
  input skips the header-based checks and the result says so.
- **History of actions:** every scan is stored in RDS, shown in the UI and used as a signal ("this sender domain was
  flagged before"), with the poisoning rule above. RDS stores only the time, the email's SHA-256, the sender domain,
  the verdict, the score and the signal ids with their weights: no addresses, subject or body.
- **"Two EC2 instances":** an Auto Scaling group with a minimum of 2 in two Availability Zones; it can grow to 4 under
  load (the performance bonus).
- **"RDS may be created in advance":** the foundation stack (RDS, Valkey, network, ECR) is applied before the demo, and
  the app stack is applied live.
- **Access:** the reviewers need to open the UI, so it is public over HTTPS through CloudFront, behind Basic auth; only
  CloudFront can reach the load balancer.
- **One region**, eu-north-1; nothing that needs us-east-1 or several regions.
- **AWS features over own code, free tier first:** no paid add-ons (WAF, GuardDuty, Performance Insights, detailed
  monitoring); the budget is the account's $100 of credits.
- **Bonuses:** ElastiCache (Valkey) and performance work are done; the Gmail add-on is not.

### Phase 1: intended differences from the Flask app

The triage service behaves like the Flask app, except for these 22 differences, approved by the project owner. The Flask
app here is the submitted version with the corrected detector and the new flag rule; its HTTP part hasn't changed. The
same table is in `contract_tests/allowed_differences.md`, and `tests/test_allowed_differences.py` checks that the two
tables are identical. Any other difference the contract suite or the differential run finds is a bug.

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

**Not differences** (the Flask app's behaviour, which the API copies; observed on the Flask app on 2026-12-18 and
pinned by the contract suite):

- A whole multipart body of 1,048,576 bytes or more is 413; the largest accepted is 1,048,575 bytes.
- The 500,000-byte limit applies to a multipart `text` field only; an urlencoded body has only the 1 MiB request limit
  (a body of 1,048,576 bytes is accepted).
- The Basic scheme name is case-insensitive, its base64 strict, its credentials UTF-8; the user name ends at the first
  colon.
- A repeated `Host` or `Content-Length` header gets 400 from the HTTP server itself (gunicorn on the Flask app,
  Tomcat on the API), before the app runs; neither answer is the app's JSON or carries its headers. A repeated
  `Content-Type` gets 400 on both too, before auth (gunicorn's page on the Flask app, JSON on the API).
- An empty file part with a file name wins over the `text` field, so the request is "empty" (400).
- A malformed multipart body (no boundary parameter, no closing boundary, or a part without
  `Content-Disposition`) is read as an empty form, so the scan gets the same 400 JSON as an empty request.

**No longer kept for parity.** Phase 1 left the detector's known errors in both apps so that their answers could be
compared: the crash on a bracketed URL, the slow patterns, the trust in a forged `Authentication-Results` header, and a
verdict raised during a history outage stored as a trusted flag. They are fixed in the detector and the database's rule,
so in both apps at once. A chunked urlencoded text over 1 MiB is refused by the API only (difference 22).

## Limitations

- The detector is rule-based: a well-written phishing email with no technical tells (clean domain, no links or attachments,
  neutral wording) scores low. On public data, without the era-biased signals, it catches about 21 % of phishing at the
  phishing level and 56 % at "suspicious", flagging 1-1.5 % of legitimate mail as suspicious (see Evaluation).
- Some weights are tuned on public corpora whose legitimate mail is from 2002 and mostly personal or mailing-list mail;
  the modern legitimate set is a technical mailing list. Modern transactional mail ("Dear customer", payment updates,
  password resets, HTML buttons) is underrepresented in both, so expect more false positives on it. The others are set by hand.
- Valkey holds two small caches, both keyed by the detector's rules version, so a new version never reuses an old entry:
  - **The email's own analysis** (`static:<rules version>:<sha256>`, 1 hour): saves little. Measured in the container, the
    analysis takes 3 ms at the median and 14 ms at the 95th percentile on corpus mail (15 synthetic samples: 1.7 / 4.3 ms);
    a cache read in compose takes 0.07 ms. Byte-identical repeats are rare too: the mails of one campaign differ in
    recipient, links and tracking ids, so each has its own SHA-256. It is the pattern a slower detector (URL reputation,
    a model) would need. Under load the measured benefit is 8-13 ms per repeated scan on the server (cached p50 12 vs 20 ms with the pool, 27 vs 39 ms with threads; see "Performance and scaling").
  - **Domain reputation** (`flag:<rules version>:<domain>`, 7 days): the SHA-256s of up to five emails that flagged a
    sender domain under the poisoning rule, written only after the scan row is committed to PostgreSQL. This one serves
    campaigns (many different mails from one flagged domain) and resilience: while the database is down, a known-bad
    domain still gets the history signal instead of only a cautious verdict. Only "flagged" is cached, never "not
    flagged": a new flag has to count on every instance at once, and a miss costs one index lookup of at most 5 entries in PostgreSQL,
    after which a found flag restores the mark. A test runs the same sequence of scans with and without Valkey and expects the
    same verdicts.
- Links wrapped by a mail gateway's link protection are unwrapped statically (Microsoft Safe Links: the `url` parameter;
  Proofpoint URL Defense v2 and v3: their own encoding) and every link check runs on the real target. Mimecast-protected
  links carry the target in an opaque token and can't be unwrapped offline; they are judged as links to Mimecast.
- Without the full Public Suffix List, the registrable domain is "the last two labels", plus a short list of
  two-label suffixes such as `co.uk` and `co.il`.
- Lookalike detection only protects the brands listed in `phishing_detector/data/brands.txt`; the TLD and shortener lists are hand-picked.
- Links are judged from their text only (never fetched or resolved), so a clean-looking URL that redirects somewhere bad is not caught.
- The `auth.*` signals read `Authentication-Results` as it stands in the file; the detector can't tell which server wrote
  it. They count for that mail only, never for the sender domain's later mail.
- The Flask app's UI has no button to clear a chosen file. With a file chosen, the server scans the file and ignores
  the pasted text, as the note under the file field says. The phase 1 UI sends only the open tab's input (Paste or
  Upload) and can clear a chosen file.

- One NAT gateway, in the first Availability Zone (eu-north-1a), serves both app subnets, to save the cost of a second one.
  If that zone fails, the instance in the other zone keeps answering requests but loses outbound access
  (image pulls from ECR, CloudWatch Logs, Secrets Manager) until the zone recovers.
- RDS and Valkey each run in a single Availability Zone, also for cost.
  If their zone fails, the database or the cache is unavailable until AWS recovers it;
  the two app instances in different zones are the highly available part of the design.

- The Valkey cache has no AUTH token. Only the app security group can reach it, every connection uses TLS,
  entries expire after 1 hour, and cached results hold no email addresses or subjects.
  The Valkey slow log (CloudWatch Logs, 7 days) can contain truncated command arguments, such as a cache key (an email's SHA-256).
- The PostgreSQL log (CloudWatch Logs, 7 days) records statements slower than 500 ms with their bind values: an email's
  SHA-256, the sender domain and the signal ids, never email content. Setting `log_parameter_max_length` to 0 in the
  parameter group would drop the values.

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

## Performance and scaling

Measured on 2026-11-07 with `scripts/load_test.py` from a PC through CloudFront: scans only, 80 % unique emails and
20 % repeats, one minute per step, two t3.micro instances (each run ended before the group scaled out). Client times
include about 80 ms of network. The last column is after the history query fix below.

| | Before (sync, new DB connection per call) | + connection pool | + 2 workers × 4 threads (gthread) | + history query fix |
|---|---|---|---|---|
| Requests/s at 5 / 10 / 20 / 30 / 50 concurrent | 33 / 53 / 53 / 52 / 52 | 48 / 96 / 124 / 96 / 137 | 47 / 91 / 163 / 217 / 243 | 49 / 93 / 182 / 249 / **297** |
| Client p50 / p95 at 10 concurrent | 177 / 274 ms | 102 / 120 ms | 107 / 135 ms | 103 / 143 ms |
| Client p95 at 50 concurrent | 1932 ms | 554 ms | 324 ms | **246 ms** |
| Errors | 0 | 504 from 20 concurrent (56 in all) | 0 | **0** |
| Server time, uncached p50 / p95 | 68 / 95 ms | 20 / 31 ms | 39 / 95 ms | 29 / 67 ms |
| Server time, cached p50 / p95 | 59 / 87 ms | 12 / 24 ms | 27 / 81 ms | 17 / 45 ms |
| CPU, RDS (max) / app instances (max) | 63 % / 42 % | 33 % / 41 % | 62 % / 72 % | **20 %** / 88 % |
| Rows in `scans` | ≈ 15 000 | ≈ 60 000 | ≈ 105 000 | ≈ 258 000 |

The stalls described below don't touch the gthread and fix columns. In those two windows the RDS log shows no
ANALYZE longer than 10 s (shorter ones aren't logged), and the server answered every scan within 1 s: 524 ms and
229 ms at most.

- **How the monitoring led to the cause.** In the first run throughput stopped at 52 requests/s while the app
  instances were at 42 % CPU and RDS at 63 %: the app wasn't busy, the database was. Every history call opened a new
  TLS connection, and PostgreSQL starts a new process for each. A small pool per worker (psycopg_pool, opened after
  gunicorn forks) cut the server time to a third and RDS CPU in half. The next limit was the two synchronous workers
  per instance waiting on the network; four threads per worker roughly doubled throughput again, at the cost of more
  CPU per request (threads share the CPU and the database). Server time grows with load in the last column because
  requests now wait on RDS together; at 243 requests/s RDS is back at 62 % and is the next limit.
- **The 504s in the middle run** were the load balancer failing to open TCP connections to the instances
  (`TargetConnectionErrorCount` matched them minute by minute). The load balancer's access logs show all of them
  (56 scans, plus 4 from a watch script) within 2.5 minutes, on both instances, each after exactly 10 seconds with no
  target status and `-1` processing times: the
  [10-second TCP connection timeout](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html)
  to the target. Meanwhile the same instances answered other requests in under 0.9 s, and gunicorn logged no worker
  timeouts or restarts. The 504s started about 5 minutes after the instances entered service, so they weren't part of
  the start-up. A repeat on the same instances at 20 concurrent requests had none, and the instances' ENA allowance
  counters (`conntrack_allowance_exceeded` and the bandwidth and packet allowances) and the container's listen-queue
  overflow counters didn't move, so the cause wasn't confirmed. With threads and keep-alive connections, all steps ran
  without an error and those counters stayed at 0.
- **Clean shutdown.** gunicorn's `worker_exit` hook closes the worker's connection pool. Before, the pool's threads
  were left running: psycopg_pool waited 5 s for each and logged a warning, and `docker stop` killed the container
  after its 10-second timeout (11 s locally; now 1 s, no warnings).
- **Keep-alive.** gunicorn keeps idle connections open for 75 seconds, longer than the load balancer's 60-second idle
  timeout, so the load balancer always closes an idle connection first. The other way round, the load balancer may send
  a request on a connection gunicorn is just closing, and the viewer gets a 502.
- **Scaling** is target tracking on requests per target (`ALBRequestCountPerTarget`, one-minute load balancer metric),
  aiming at 4400 requests per minute per instance: 60 % of the about 121 requests/s each instance served in the last
  run (the client's 50 concurrent requests didn't reach the instances' limit). Not CPU, because the bottleneck is the
  workers waiting on PostgreSQL and Valkey, which doesn't show as CPU (42 % in the first run while requests queued);
  without detailed monitoring the EC2 CPU metric arrives every 5 minutes, so scaling would lag by 10-15 minutes; and CPU
  above the t3 baseline costs extra in unlimited mode. Terraform sets the group's minimum (2) and maximum (4) and ignores
  its desired count (`ignore_changes = [desired_capacity]`): the policy owns the number of instances, and a plan after a
  scale-out doesn't pull the group back to two.
- **First scale-out test** (2026-11-07, 12 minutes at 50 concurrent requests, before the history query fix). The
  policy worked:
  - the alarm fired 4 min 57 s after the load started, after three one-minute datapoints of 6168-6608 requests per
    target;
  - the group went from 2 to 3 instances (target tracking asked for 3, not 4: 2 × 6168 / 4400 = 2.8);
  - the new instance was healthy about 2 minutes after its launch;
  - no request failed during the run;
  - after the scale-out, Auto Scaling lowered the scale-in alarm's threshold from 3960 to 3080 requests per target.
    Once the per-target count had stayed below it for 15 minutes, the group went back to 2 instances, 18 minutes after
    the load ended;
  - a full `terraform plan` afterwards showed no changes: the group's desired count isn't managed by Terraform.

  But throughput didn't grow. It fell from 231 to 145 requests/s, client p95 rose from 337 to 800 ms, and RDS CPU went
  from 54 % to 98 %. The database had become the limit:
  - Each scan counts the earlier phishing verdicts for its sender domain (the history check). That query reads every
    phishing row of the domain, so it slows down as the table grows.
  - The table grew from about 105 000 to 236 000 rows during the run. The load test reuses 15 sample emails, so a few
    domains collect all the rows; real traffic spreads over more domains, but a busy one would grow the same way.
  - Locally, `EXPLAIN ANALYZE` of that count on 150 000 rows of one domain read every page of the table (30 ms). The
    pages read grow in step with the rows.
- **Scale-out test after the fix** (2026-11-07, 10 minutes at 50 concurrent requests). The policy and the throughput
  both worked:
  - the alarm fired after 1.5 minutes: the load steps just before had already pushed the per-target count over the
    target;
  - the policy asked for 5 instances (2 × about 9000 / 4400) and got the maximum of 4; both new instances were healthy
    about 2 minutes later;
  - throughput rose with the instances: 281-302 requests/s on 2 instances, 268-437 on 4. On the client, p50 fell from
    158 to 110 ms; on the server, from 42 to 23 ms;
  - RDS CPU went from 21-25 % to 32-44 %, and no request failed;
  - scale-in went one instance at a time: 4 → 3 seventeen minutes after the load, 3 → 2 about five minutes later. The
    stopped instances shut down cleanly in 0.4 s, and the full `terraform plan` afterwards had no changes.

  During the run, requests stalled together. About every 70 seconds every connection stopped for 2-14 s, and the
  slow requests on every instance ended in the same second. Throughput swung between 268 and 437 requests/s and client
  p99 reached 1 s; no request failed. The diagnosis below ties the stalls to automatic ANALYZE, not to the number of
  instances.
- **The maximum of 4 instances** stays. The task needs 2, and 2 instances have a large margin: 297 requests/s at 20 %
  RDS CPU.

### Stalls under load: diagnosis (2026-11-07)

A third run with the same load (50 concurrent for 10 minutes, the group again went from 2 to 4). On a separate
read-only connection through SSM, `pg_stat_activity` was sampled every 0.5 s. Before and after, `pg_stat_wal` and
`pg_stat_checkpointer` were read, and the checkpoint and autovacuum lines were taken from the RDS log.

**What was observed.**
- Five stalls in 10 minutes, 4-52 s long, the longest request 16 s.
- Three of them came while the group still had 2 instances (16 connections). The number of instances and connections
  isn't the trigger.

**Every stall was an automatic ANALYZE of `scans`.**
- The RDS log logs ANALYZE runs longer than 10 s. Each stall started and ended in the same seconds as one of them:
  5 of 5 in this run and 5 of 5 in the run before.
- Each ANALYZE took 18-52 s but used only 2-5 s of CPU.
- **How often depends on the insert rate.** Autovacuum analyzes a table again after 5 % of its rows have changed
  (`autovacuum_analyze_scale_factor` 0.05, the RDS setting). The load test inserts about 300 rows a second, so here
  ANALYZE ran every 1-2 minutes. That's a property of the synthetic load: a real mail flow changes the table far more
  slowly, so ANALYZE would be rare.

**What the database showed during a stall.**
- The sampler's own query didn't return for 8-23 s.
- Around that gap, the app's connections were `active` with no wait event, next to an active autovacuum worker.
- No row or table lock waits; once, a single session briefly waited to extend the table (`Lock/extend`). WAL waits
  (`WALWrite`, `WalSync`) were as rare as outside the stalls.

**Ruled out.**
- **Locks:** no row or table lock waits.
- **WAL and checkpoints:**
  - 117 MB of WAL in 14 minutes, 2.8 % of it full-page images;
  - 2 timed checkpoints and no requested ones;
  - WAL fsync took 1.0 ms on average;
  - checkpoints don't line up with the stalls.
- **Disk:** latency about 1 ms, queue at most 0.4.
- **Also normal:** CPU credits and Valkey.
- **The app:** the database stopped answering a separate session too, for all instances at once.

**Not proven: why one ANALYZE stops everything.** The working hypothesis is memory.
- The instance has 1 GiB, about 90 MB free and 85-133 MB in swap.
- ANALYZE holds a sample of 30 000 rows in memory, the jsonb `signals` included.
- Its high system CPU time fits page reclaim, which PostgreSQL doesn't report as a wait event.
- Against it: `SwapUsage` didn't rise at each stall. That metric shows swap in use, not paging.

**How to check.** Turn on Enhanced Monitoring (OS memory, swap in and out per second, the process list) or Database
Insights (wait events and CPU over time), then run the same test.

**What next, in order (none of it implemented or tested):**
1. Turn off or lower the statistics for `signals` and `email_sha256`: no query filters on them.
2. Give `scans` its own autoanalyze threshold, so a steady insert rate doesn't analyze it every minute or two.
3. Turn on Enhanced Monitoring and repeat the same test, to confirm the mechanism.
4. A retention period for scans, or monthly partitions: a smaller table makes each ANALYZE cheaper.
5. A larger database class.

### The history query

**How it was found.** In the first scale-out test, a third instance made things worse: throughput fell from 231 to
145 requests/s while RDS CPU reached 98 %. The history check counted the earlier trusted phishing verdicts of the
sender domain, and `EXPLAIN` showed the count reading every phishing row of that domain, so each scan got slower as the
table grew.

**What changed.**
- The poisoning rule is a column PostgreSQL computes itself, today
  `trusted boolean GENERATED ALWAYS AS (signals @> '[{"id":"sender.lookalike_domain"}]' AND score >= 50 AND NOT signals @> '[{"id":"history.domain_flagged"}]') STORED`.
  Every writer fills it, also the previous app version during a rollout. All measurements in this section were made with the
  first rule, where a DMARC pass was trusted too (`signals @> '[{"id":"auth.dmarc_pass"}]' OR signals @> '[{"id":"sender.lookalike_domain"}]'`).
- One partial index holds only the rows the check can count.
- The check reads at most 5 of them and never the table (an index-only scan). It only needs to know that some exist,
  and the cache mark already held 5.

| Query | Index | Why |
|---|---|---|
| History check: `WHERE sender_domain = $1 AND verdict = 'phishing' AND trusted AND email_sha256 <> $2 ORDER BY email_sha256 LIMIT 5` | `scans_trusted_flag_shas`: `(sender_domain, email_sha256) WHERE verdict = 'phishing' AND trusted` | At most 5 index entries, whatever the table size. The query repeats the index's condition word for word, so the planner can use it, and only this index returns rows in that order (see the lesson below). |
| Latest scans (`/api/history`): `ORDER BY id DESC LIMIT n` | the primary key, read backwards | No extra index needed. |
| Insert a scan | the primary key; the partial index only for a trusted phishing row | The old `(sender_domain, verdict)` index took an entry for every row. Nothing but the old count used it (`EXPLAIN` and `pg_stat_user_indexes`), so it is dropped. |

**Why writes got cheaper.** Most inserts now update one index instead of two; only trusted phishing rows touch the
partial index. Its entries are larger, though: each carries the SHA-256 and can't be deduplicated. In the synthetic
benchmark, with 10 % trusted phishing rows, the new index is 20 MB against 10 MB for the old one at 1.5 million rows.
On RDS it is 3.1 MB for about 258 000 rows. Insert time wasn't measured.

**Why it matters for campaigns.** A campaign is one hot domain: thousands of phishing scans from the same sender within
hours. That was the worst case for the old count, which read all of them on every scan. Now a hot domain costs the
same as a quiet one: the first 5 entries end the lookup. A spoofed domain (phishing but never trusted) has no entries
at all.

**Measured locally** (`scripts/history_query_bench.py`, PostgreSQL 18 in Docker, rows shaped like the load test;
server execution time, median of 25):

| Rows | Domain | Before | After |
|---|---|---|---|
| 150 000 | hot (lookalike campaign) | 8.3 ms, 3963 pages | 0.012 ms, 4 pages |
| 150 000 | spoofed | 8.3 ms, 3963 pages | 0.009 ms, 3 pages |
| 1 500 000 | hot (lookalike campaign) | 125 ms, 39 606 pages | 0.012 ms, 7 pages |
| 1 500 000 | spoofed | 123 ms, 39 606 pages | 0.009 ms, 3 pages |

A quiet domain takes about 0.01 ms both ways.

**On RDS** (`EXPLAIN (ANALYZE, BUFFERS)` run read-only in the app container through SSM, about 258 000 rows):
- an index-only scan of `scans_trusted_flag_shas` for a hot, a legitimate (DMARC pass, so trusted under the first
  rule), a spoofed and a never-seen domain;
- 0.02-0.13 ms, 3-8 pages each;
- that held with no page marked all-visible yet (`relallvisible` 0 of 12 274 pages).

**A lesson about the planner.** The first version of the query (`... LIMIT 5`, no `ORDER BY`, index
`(sender_domain) INCLUDE (email_sha256)`) passed its local plan test and was 0.01 ms in the benchmark. On RDS it made
things worse: 71-82 requests/s at 98 % RDS CPU.
- **On RDS it ran as a sequential scan.** The planner treats the domain, the verdict and `trusted` as independent.
  Legitimate mail passes DMARC, so `trusted` was common, and phishing is common in the load test, so it expected about
  9000 matches for a domain that had none. With `LIMIT 5`, a sequential scan that stops after 5 rows looked cheap. For a
  domain with no flags it read the whole table, 16-17 ms each time.
- **Why the local test missed it.** Its data was unrepresentative: the quiet domains' mail didn't pass DMARC. It also
  ran `VACUUM ANALYZE` before `EXPLAIN`. VACUUM marks pages all-visible, which makes the index-only scan look cheap.
  After the migration rewrote the table on RDS, no page was all-visible.
- **What didn't help.** `ANALYZE` alone didn't change the plan. Extended statistics fixed the estimate for domains
  without flags, but then a hot campaign domain got the sequential scan; its rows are the newest, at the end of the
  table. `ORDER BY id DESC` let the planner walk the primary key backwards instead, with the same result.
- **The fix is the query's shape.** `email_sha256` is in the index key and the query orders by it. Only this index
  returns rows in that order, so it is the only plan that can stop after 5 rows. Any other plan has to read and sort
  every match. This holds whatever the statistics say: it was checked with and without `ANALYZE`, with an empty
  visibility map and for the generic plan of a prepared statement.
- **The plan test now** makes `trusted` common under today's rule (20,000 rows of a lookalike campaign after 20,000
  others) and doesn't VACUUM. On the first version of the query it fails (sequential scan); on the current one it passes.

**The migration** runs at every start of every instance (`webapp/storage.py`, `migrate`):
- Each step runs only when needed.
- The instances take turns under an advisory lock. The lock is polled with `pg_try_advisory_lock`: a session blocked in
  `pg_advisory_lock` made a concurrent `CREATE INDEX CONCURRENTLY` fail with "deadlock detected" in a local test.
- An index left invalid by an interrupted build is dropped and built again.
- After a change to the column or the index it runs `ANALYZE scans`, so the column has statistics at once.
- **A table with the first rule gets the new expression** (`ALTER COLUMN trusted SET EXPRESSION`), which rewrites the
  table, its old rows included. The step runs only while the column's expression still names `auth.dmarc_pass`: run at
  every start, it would rewrite the table every time.
- **Adding the generated column rewrites the table under an exclusive lock.** On RDS, with about 250 000 rows, the
  whole first migration took 5.5 s. The slowest request in those seconds waited 1.9 s, and none failed. The migration
  gives up after 5 s of waiting for the lock rather than queue the app behind it. On a large table you'd instead add a
  plain column, fill it in batches, then switch the queries.
- **The index is built with `CONCURRENTLY`**, so writes continue. The second migration (new index, `ANALYZE`, drop the
  first partial index) took 2.3 s on RDS.
- **During the refresh**, the instances still on the old version count without an index (a full scan) until they are
  replaced.
- **A rollback to that version** builds the old index again at its start (a short write lock), and the next
  roll-forward drops it.

**Next steps:** a retention policy for scans (the check only needs recent history), or monthly partitions so old scans
are dropped a partition at a time. Beyond that, a larger database class.

## Screenshots

Taken on 2026-11-07 in the deployed stack; account numbers and ARNs are blurred.

- [`01-ui-scan-result.png`](docs/screenshots/01-ui-scan-result.png): The web UI through CloudFront: verdict, score and indicators of a synthetic phishing sample (links defanged, nothing clickable).
- [`02-basic-auth-prompt.png`](docs/screenshots/02-basic-auth-prompt.png): Basic auth in front of everything except `/healthz`.
- [`03-dashboard.png`](docs/screenshots/03-dashboard.png): Dashboard `phishdet-overview` around the drill: one unhealthy target, replacement, two healthy again.
- [`04-dashboard-latest-events.png`](docs/screenshots/04-dashboard-latest-events.png): The dashboard's latest-events table: app JSON lines; the bracketed lines are the previous version's gunicorn stop messages, from before gunicorn logged JSON.
- [`05-targets-unhealthy.png`](docs/screenshots/05-targets-unhealthy.png): Target group during the drill: one target unhealthy 21 s after the service stopped, the old one draining.
- [`05b-targets-healthy-after.png`](docs/screenshots/05b-targets-healthy-after.png): After the drill: both targets healthy.
- [`06-alarm-unhealthy-hosts.png`](docs/screenshots/06-alarm-unhealthy-hosts.png): Alarm `phishdet-unhealthy-hosts` and its history: OK → ALARM → OK, each "Successfully executed action".
- [`07-alarm-mails.png`](docs/screenshots/07-alarm-mails.png): The ALARM and OK e-mails (address hidden).
- [`08-asg-activity.png`](docs/screenshots/08-asg-activity.png): Auto Scaling activity: the failed instance terminated and a replacement launched within 48 s.
- [`09-asg-instance-refresh.png`](docs/screenshots/09-asg-instance-refresh.png): Instance refresh history: rollout, rollback and rollout again, each without failed requests.
- [`10-logs-insights-scans-by-verdict.png`](docs/screenshots/10-logs-insights-scans-by-verdict.png): Saved Logs Insights query `phishdet/scans-by-verdict`. The counts are smoke tests and the drill and rollout watches on the synthetic samples, not real traffic.
- [`11-ecr-scan.png`](docs/screenshots/11-ecr-scan.png): ECR scan of an image on the current base: 0 critical, 4 high (glibc, zlib; no fixed Debian package yet).
- [`12-log-groups.png`](docs/screenshots/12-log-groups.png): Where the logs are: five log groups, kept 7 days, four metric filters on the app log.

## Next steps

- The Gmail add-on (the assignment's bonus): an Apps Script add-on that sends the open message's source to `/api/scan`
  and shows the verdict and indicators in the side panel.
- The stalls under synthetic load: the ordered list under "Stalls under load: diagnosis".
- Detector, beyond static rules:
  - URL reputation for links that no rule flags ([Google Safe Browsing](https://developers.google.com/safe-browsing),
    [URLhaus](https://urlhaus.abuse.ch/)), sending only the URL, never the email;
  - domain age from [RDAP](https://about.rdap.org/): phishing domains are often days old;
  - resolve Mimecast-protected links (opaque token, needs Mimecast's API) to check their real target;
  - machine learning on modern labelled data (phishing and legitimate mail of the same era, with headers),
    starting with logistic regression over these same rules so each rule keeps one readable weight.

- A NAT gateway in each Availability Zone, each app subnet routed to the one in its own zone
  (about $1.22 per day per extra NAT gateway with its public IPv4 address).
- Multi-AZ RDS (a standby in the second zone; db.t4g.micro goes from $0.016 to $0.033 per hour)
  and a Valkey replica in the second zone with automatic failover (one more cache.t4g.micro node, $0.016 per hour).
- A customer-managed KMS key for ECR, CloudWatch Logs, Secrets Manager, ElastiCache and the alarm topic (about $1 per month);
  it would close the KMS-related scanner findings listed under Security.
- A custom domain: an ACM certificate on CloudFront (TLS 1.2+ minimum) and HTTPS between CloudFront and the ALB,
  or a CloudFront VPC origin so the ALB can be internal. Optionally a secret origin header checked by the ALB, so only this distribution
  (not any CloudFront distribution) can reach it.
- AWS WAF on CloudFront (rate limiting, managed rule groups).
- ElastiCache IAM authentication for Valkey, so the app connects with its instance role instead of relying on network access alone.
