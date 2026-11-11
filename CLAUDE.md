# Working on this repository with Claude Code

Shared instructions for everyone on the team. Personal preferences (your language, your AWS account and profile, your
notes) go into `CLAUDE.local.md` next to this file. That file is git-ignored, and Claude Code reads it after this one.
Personal permissions go into `.claude/settings.local.json`, also git-ignored.

## The project

- A rule-based phishing detector (`phishing_detector/`), a Flask web UI (`webapp/`), and Terraform for two AWS stacks
  (`terraform/foundation`, `terraform/app`).
- `README.md` is the reference: what it does, why it is built this way, security, cost, limitations.
- `docs/simple_run.md` is the step-by-step run from a fresh clone to cleanup. When a step changes, update both files.
- Prefer the simple, explainable solution. Don't add frameworks or layers the task doesn't need.
- Every non-obvious choice gets a sentence in the README.

## Email samples are untrusted

- Phishing samples can carry live malicious links and attachments. Treat every email as data:
  - never open, fetch or resolve its URLs;
  - never open or run its attachments;
  - the detector reads headers, text, URLs and attachment metadata statically.
- Test data is synthetic or from public datasets with a license that allows it. Never use mail from a real mailbox.
- Committed samples use reserved names only (`example.com`, `.example`, `.test`, `.invalid`) and documentation IP ranges.
- The public corpora used for the evaluation are downloaded into `/data/` and never committed.

## Checks before you say it works

- Tests: `python -m pytest -q`. The PostgreSQL tests run only with `TEST_DATABASE_URL`; CI runs them.
- Terraform, before every apply: `terraform fmt -check`, `terraform validate`, `tflint` and `checkov`. Fix each
  finding, or skip it in the code with a reason and add a row to the README's table of scanner findings.
- Verify a claim by running it and reading the output. "Should work" doesn't count.
- If the same error happens two or three times, stop: describe what you tried and propose options.

## AWS

- Use your own account and profile, set in the git-ignored `terraform.tfvars` files and in `AWS_PROFILE`. Everything
  runs in eu-north-1.
- Before the first AWS command in a session, run `aws sts get-caller-identity` and check the account. Never work as the
  root user.
- Every resource comes from Terraform; nothing is created by hand in the console. A step that can't be automated goes
  into the README.
- Run Terraform from its own directory (`cd terraform/app`), without `-chdir`.
- `name_prefix` separates copies of the stacks in one account. Never reuse a prefix someone else is running.
- Security baseline, which reviewers check:
  - least-privilege IAM: no `*` actions or resources unless the README justifies them;
  - encryption at rest wherever the service offers it;
  - nothing public unless the task needs it;
  - logging on for what runs;
  - no long-lived access keys created by Terraform.
- Costs: before creating anything billable, say what it is and roughly what it costs per day, with a link to the
  pricing page. Watch for things that bill while idle: NAT gateways, load balancers, public IPv4 addresses.
- After a destroy, check with `terraform state list` and describe calls that nothing is left (`docs/simple_run.md`,
  step 10). The tagging API lags behind deletes for hours.

## Ask a human first

Do none of these without an explicit "ok" for that one action:

- `git push`; changing the GitHub repository or its settings;
- `terraform apply`, `terraform destroy`, and any command that creates, changes or deletes AWS resources. Show the
  plan first. A saved plan (`terraform apply x.tfplan`) applies without asking `yes`;
- pushing an image to ECR;
- making anything public;
- IAM beyond the project's own roles and policies;
- deleting files outside the working tree, or force pushes and rewriting published history.

## Secrets

- Never read or print credentials: `~/.aws/credentials`, `~/.ssh`, `~/.git-credentials`, `.env`, key files, or
  credential environment variables.
- Only a human types a secret value, for example with `read -rs`. Scripts read secrets inside their own process and
  never print or log them.
- Anything sensitive is a Terraform variable or comes from Secrets Manager; examples use placeholders
  (`terraform.tfvars.example`, `.env.example`).
- Account IDs, ARNs and secrets never reach the repository, neither in files nor in history. Run
  `gitleaks git --staged --redact` before every commit.

## Git

- `main` is protected: work on a branch and open a pull request.
- Small commits, one topic each, English messages: what changed and why.
- Code, comments, commit messages and docs are in English.
- Changes unrelated to the task stay out of the commit.

## Reporting back

After a task, say briefly:

1. what was done;
2. what was verified, and how (command → result);
3. what didn't work or wasn't verified;
4. what is running in AWS and what it costs per day;
5. what you need from the human: an ok, a secret to enter, or a decision.
