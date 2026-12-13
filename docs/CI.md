# Private CI

Updated: 2026-12-09 (TASK-021; external audit 2026-12-08, §6 8.13 and 6.1, §8 gate C8;
TASK-025, exit status).

`.github/workflows/ci.yml` runs on every `push` and `pull_request` of the **private**
GitHub repository. It needs no repository secret: the integration suite and the smoke test
run on `compose.yaml`'s fake development values, and the workflow references no
`secrets.` at all. `tests/unit/test_ci_workflow.py` keeps the properties below true.

| Property | Setting |
|---|---|
| Permissions | `contents: read` for the whole workflow; no job widens it |
| Concurrency | one run per workflow and ref (`ci-<workflow>-<ref>`); a newer push cancels the older run |
| Checkout | `persist-credentials: false` in every job |
| Runners | `ubuntu-24.04` (the integration and smoke jobs need its Docker Engine and Compose v2) |
| Actions | official ones only (`actions/checkout`, `actions/setup-python`, `actions/upload-artifact`; `astral-sh/setup-uv`, Astral's own), pinned to the **full commit SHA** of a release with its version as the comment (`@<sha>  # vX.Y.Z`; TASK-033, P4-C3; lookups and Dependabot review in [`RELEASE.md`](RELEASE.md) §2) |
| Dependencies | `uv sync --frozen` (exactly `uv.lock`); uv 0.13.13, the Dockerfile's version |
| Images | built from the Dockerfile (pinned bases); `postgres:17` by tag, its digest recorded on every run |

## Jobs

| Job | What runs | Proves |
|---|---|---|
| `verify` | Python from `.python-version` (`actions/setup-python`), uv 0.13.13, `uv sync --frozen`, `make verify` (ruff check, ruff format --check, mypy --strict src, mypy --strict examples/agent (TASK-029), pytest -m "not integration"), then `pytest tests/unit` and `pytest tests/regressions` again with JUnit files | The sandbox-safe gate passes on the full commit in a clean runner, from the lockfile alone |
| `integration` | The owner's procedure: `docker compose --profile test build`, then `docker compose --profile test run --rm tests` (plus `-T`, the evidence directory and `PYTEST_ADDOPTS`, see below); `docker compose … down -v` always | The whole integration suite (PostgreSQL 17, the service roles, migrations, pause points, the stress test) passes on the commit, in the images built from it |
| `smoke` | `python3 scripts/smoke --docker docker --evidence artifacts/smoke.jsonl` | Two real processes over TCP: gateway → executor, authentication, refund, replay, approval, denial, the executor's token check, a transport failure and its reconciliation (`scripts/smoke`'s docstring lists every step) |
| `browser` | `bash scripts/console-browser --docker docker --out browser-out` (TASK-040) | The console's pages, headers, cookies and framing hold in a real Chromium, in both languages; its port is published on `127.0.0.1` only, checked from the host ([`BROWSER_TESTS.md`](BROWSER_TESTS.md)). **Not a required check yet** (below) |
| `secret-scan` | gitleaks (`ghcr.io/gitleaks/gitleaks:v8.28.0`, by tag) in `git` mode over the full history (`fetch-depth: 0`) with `.gitleaks.toml` | No committed secret in any commit reachable from the checkout, beyond the declared development values |

### How the integration job differs from the owner's command

The tests service has no option of its own for a JUnit file or an evidence directory, so
the workflow adds, on the `run` command line only (nothing in `compose.yaml` changes):

- `-T`: no TTY on a CI runner;
- `-v "$PWD/evidence:/evidence"`: a throwaway runner directory (mode 0777, the container
  runs as uid 10001) for the JUnit file and `stress.json`; `compose.yaml` itself still
  has no bind mount;
- `-e AGENTGUARD_EVIDENCE_DIR=/evidence`: the stress test writes `stress.json` there
  (`tests/stress_evidence.py`);
- `-e "PYTEST_ADDOPTS=--junitxml=/evidence/integration-junit.xml -rA"`: the JUnit file and
  one `PASSED`/`FAILED` line per test in the log. The service's own command
  (`pytest -p no:cacheprovider -m integration`) is unchanged.

### The browser job

The job `browser (Playwright)` runs the owner's script unchanged. The step is that one
command, without a pipe, so its status is the script's. It uses no new third-party action:
the browser comes from the `browser` image, built from the lockfile.

**Owner step, not done:** it is not in the ruleset's required checks. After a few green runs
in a row, add `browser (Playwright)` to the ruleset `main` next to the other four, and then
update [`RELEASE.md`](RELEASE.md) and `tests/unit/test_release_files.py` (`not_required`).
Until then a red `browser` job does not stop a push to `main`: look at it before pushing.

## Artifacts

Each job uploads `artifacts/` (`browser`: `browser-out/`) as `<job>-<commit sha>`, also when it fails
(`if: always()`). None holds a key, a token or a password: the integration and smoke
jobs use the fake development values, the smoke script never prints its keys, and
gitleaks runs with `--redact`.

| Artifact | File | Content |
|---|---|---|
| `verify-<sha>` | `versions.txt` | commit, ref, run id, OS, kernel, Python, uv |
| | `uv-sync.log`, `verify.log` | complete output of `uv sync --frozen` and `make verify` |
| | `unit-junit.xml`, `unit.log`; `regressions-junit.xml`, `regressions.log` | per-test results and counts of `tests/unit` and `tests/regressions` |
| | `exit-codes.txt` | `make verify exit=…`, `pytest tests/unit exit=…`, `pytest tests/regressions exit=…` |
| `integration-<sha>` | `versions.txt` | commit, ref, run id, OS, kernel, Docker, Compose, `postgres_image`, `postgres_repo_digests` (the resolved digest), `postgres_image_id`, the tests image's Python and uv |
| | `build.log` | complete `docker compose --profile test build` output |
| | `integration.log` | complete pytest output (one line per test with `-rA`, the summary line with the counts) |
| | `integration-junit.xml` | per-test results and counts |
| | `stress.json` | seed, iterations (requested, completed), operations per kind, outcome per kind (`completed`, `lock_timeout`, `deadlock`), SQLSTATEs seen with counts, final request states, duration, `passed` |
| | `services.log` | the application services' logs, named explicitly (`migrate`, `executor`, `app`, `console`, `tests`; sanitized, docs/LOGGING.md). Never `db`: PostgreSQL server logs are outside the C5 scope and are not exported (TASK-022, second external review R05) |
| | `exit-codes.txt` | `integration exit=…` |
| `smoke-<sha>` | `versions.txt` | commit, OS, Python 3, Docker, Compose |
| | `smoke.jsonl` | one JSON line per step: `step`, `result`, `status` or `exit_code`, `state`, `duration_ms`, `reason`; then `summary` |
| | `smoke-stderr.log` | after a failure only: the last 200 lines of the app and executor logs |
| | `exit-codes.txt` | `smoke exit=…` |
| `browser-<sha>` | `host-check.json`, `summary.json` | the checks from the host; the counts, versions, the second-port record and the minor accessibility findings |
| | `*.png` | the screenshots, synthetic pages only |
| `secret-scan-<sha>` | `versions.txt` | the gitleaks image, its digest, the number of commits scanned |
| | `gitleaks.log`, `gitleaks.json` | the scan output and the (redacted) findings report; `[]` when clean |
| | `exit-codes.txt` | `gitleaks exit=…` (0 clean, 1 leaks found) |

## Reading the evidence

- **Counts.** In a JUnit file, the `<testsuite>` element's `tests`, `failures`, `errors`
  and `skipped` attributes; the last line of each pytest log says the same
  (`N passed, M deselected in …`). For example:
  `python3 -c "import sys,xml.etree.ElementTree as E; s=E.parse(sys.argv[1]).getroot(); s=s if s.tag=='testsuite' else s[0]; print({k: s.get(k) for k in ('tests','failures','errors','skipped')})" integration-junit.xml`.
- **Exit codes.** `exit-codes.txt` in each artifact; a job is green only if every code is 0.
  From the first run on the TASK-025 commit on, each line is the command's own status. For
  runs #1–#11 it is not: see "Exit status (TASK-025)" below.
- **Versions.** `versions.txt`; the PostgreSQL line `postgres_repo_digests=["postgres@sha256:…"]`
  is the exact image the suite ran against.
- **Stress.** `stress.json`: `passed: true`, `completed_iterations == iterations` (200 by
  default), `outcomes` and `sqlstates` with no `deadlock` / `40P01` (lock timeouts `55P03`
  are allowed and counted, ADR-002). `AGENTGUARD_STRESS_SEED=<seed>` replays the same
  operation mix (not the same thread schedule; audit §6.1).
- **Smoke.** Every line `"result":"PASS"` and the `summary` line `"exit_code":0`; the
  `state` column shows the contract: `SUCCEEDED`, `SUCCEEDED` (replay, status 200),
  `PENDING_APPROVAL`, `PENDING`, `SUCCEEDED` (approve), `DENIED`, status 401 for the
  executor without a token, `UNKNOWN`, `EXPIRED`.
- **Secret scan.** `gitleaks.json` is `[]`. A finding is triaged by the owner: a real
  secret is rotated and the history question decided explicitly; a fake test value is
  documented. The allowlist is never widened to make CI green
  (`tests/unit/test_gitleaks_config.py` fails if it is).

## Exit status (TASK-025)

**Default shell and pipefail.** The workflow sets `defaults: run: shell: bash`, so GitHub
runs every `run:` step as `bash --noprofile --norc -eo pipefail {0}`: `-e` stops the step
at the first failing command, and with `pipefail` a pipeline fails when any of its
commands fails, not only the last one. As defence in depth, every `run:` script that
contains a pipe also starts with `set -o pipefail`, so it stays correct if the default is
ever removed. Every command substitution is a plain assignment (`v="$(cmd)"`), so a
failing `docker version`, `uv --version`, `git rev-list` or `docker image inspect` in a
versions step fails that step; an `echo "x=$(cmd)"` would not. The only tolerated failures
are the two `|| true` of "Collect evidence and service logs" (`if: always()`), commented as
intentional.

**The defect.** Until TASK-025 the workflow had no `shell`. On a Linux runner GitHub then
runs `bash -e {0}`, without `pipefail`. The steps that capture output as
`cmd 2>&1 | tee artifacts/x.log || status=$?` took the status of the pipeline's last
command, `tee`, which is always 0. `status` stayed 0, `exit-codes.txt` recorded `exit=0`
and the step passed **whatever `cmd` returned**. Affected: `verify` (`uv sync --frozen`,
`make verify`, `pytest tests/unit`, `pytest tests/regressions`), `integration` (`build`,
the integration suite), `secret-scan` (gitleaks) and the three versions steps. `smoke`'s
own status was not affected (`python3 scripts/smoke … || status=$?` has no pipe).

**Earlier runs (#1–#11).** For these runs `exit-codes.txt` and the job's green check are
not proof of success on their own. The authority is the JUnit files (the `<testsuite>`
`failures` and `errors` attributes; "Reading the evidence" above) and the logs (pytest's
summary line, `gitleaks.log`, `smoke.jsonl`). In the runs so far the JUnit files and logs
show 0 failures and 0 errors: no false green hid a test failure.

**The one observed false green: run #10, `secret-scan`** (commit `071c378`).
`gitleaks.log` and `gitleaks.json` report `leaks found: 1` (the C8 evidence quoting the
idempotency-key fixture, `docs/evidence/2026-12-09_C8.md:41`), yet `exit-codes.txt` says
`gitleaks exit=0` and the job was green. The finding was triaged as a false positive and is
ignored by its exact fingerprint (`79de943`); the allowlist is unchanged.

**Tests.** `tests/unit/test_ci_workflow.py` ("exit status (TASK-025)"): the default shell
is bash; every piped step starts with `set -o pipefail` (a small tokenizer, not a regex;
quoted pipes, `||`, comments and arithmetic do not count); every recorded `exit=${var}` is
initialised to 0, set only by `|| var=$?` and ends the step as `exit`; no step or job uses
another shell; no command substitution loses its status; `|| true` only in the evidence
collection. Behavioural: each affected step's own script runs under bash exactly as GitHub
would (and once more as `bash -e`, as if the default were removed) with fake tools on
`PATH` under `tmp_path`, no Docker: with gitleaks stubbed to exit 1 the step exits 1 and
records `gitleaks exit=1` (before the fix: exit 0 and `gitleaks exit=0`); likewise
`make verify`, both pytest runs, `uv sync`, the build, the integration suite and the
versions commands; a positive control runs every step with every tool passing.

**Final evidence.** Condition D4 needs a green CI run on the TASK-025 commit (or later):
the first run whose `exit-codes.txt` lines are the commands' own statuses.

## Database server logs

PostgreSQL server logs are outside the C5 scope and are not exported: the integration
job collects `services.log` from the application services by name, never from `db`
(second external review R05, TASK-022). A non-synthetic deployment needs its own server
logging policy (docs/LOGGING.md, "Scope").

## What CI does not cover

- The demo profile (`compose.demo.yaml`, prod secrets, the agent sandbox and its isolation
  probe) stays owner-run on the host (`docs/DEMO.md`); gate C7's evidence is
  `docs/evidence/2026-12-09_C7_isolation_probe.md`, and condition D3's (by IP and port,
  with positive controls) is the owner run of `scripts/demo-isolation-check` (TASK-023).
- `scripts/regression-proof` (a git worktree of `82b59b1`) is owner-run
  (`docs/RELEASE_CHECKLIST.md`). CI runs the same regression file on the commit itself.
- The stress test proves the absence of deadlocks for the seeds it ran, not in general.

## Follow-ups (owner)

1. **Pin every action to a commit SHA**: done in TASK-033 (P4-C3). Every `uses:` is
   `owner/repo@<sha>  # vX.Y.Z`, from the owner's `git ls-remote` lookups
   ([`RELEASE.md`](RELEASE.md) §2). `tests/unit/test_ci_workflow.py` requires the form
   and the exact SHAs (`EXPECTED_PINS`), so a Dependabot PR that moves a pin updates that
   table in the same PR. Dependabot keeps the pins current: it updates the SHA and the
   comment.
2. **Branch protection** on `main`: **done** (owner, 2026-12-12, P4-C2, post-release
   review PR-02; recorded in TASK-035). The repository is public since 2026-12-12;
   rulesets `main` (the four jobs above as required checks, linear history, no force
   push, no deletion, bypass list empty) and `release-tags` (`v*`). A push goes to the
   branch `ci-check` first and to `main` once CI is green ([`RELEASE.md`](RELEASE.md) §1).
3. Optionally pin `postgres:17` and the gitleaks image by digest, using the digests the
   first runs recorded in `versions.txt`.

### Owner decisions (2026-12-09, TASK-021 review)

- **gitleaks findings** (on test fixtures or anywhere): the owner triages each one. A real
  secret is rotated. An accepted false positive goes to `.gitleaksignore` by its exact
  fingerprint, with a one-line `#` justification above it. The `.gitleaks.toml` allowlist
  is never widened. Procedure: `docs/RELEASE_CHECKLIST.md`, step 3.
- **Smoke deleting volumes**: accepted. `scripts/smoke` runs `down -v` first and last on
  the `agentguard` project; the demo database is disposable (`docs/DEMO.md`).
- **Dependabot**: the `uv` entry stays (`.github/dependabot.yml`).
- **Build context**: `.dockerignore` excludes `.env`, `.env.*`, `.github/` and
  `REPORT_TASK-*.md` (kept true by `tests/unit/test_compose_files.py`).
