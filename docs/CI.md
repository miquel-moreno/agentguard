# Private CI

Updated: 2026-12-09 (TASK-021; external audit 2026-12-08, §6 8.13 and 6.1, §8 gate C8).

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
| Actions | official ones only (`actions/checkout`, `actions/setup-python`, `actions/upload-artifact`; `astral-sh/setup-uv`, Astral's own), pinned by **major tag** with a comment; SHA pinning is a follow-up (below) |
| Dependencies | `uv sync --frozen` (exactly `uv.lock`); uv 0.13.13, the Dockerfile's version |
| Images | built from the Dockerfile (pinned bases); `postgres:17` by tag, its digest recorded on every run |

## Jobs

| Job | What runs | Proves |
|---|---|---|
| `verify` | Python from `.python-version` (`actions/setup-python`), uv 0.13.13, `uv sync --frozen`, `make verify` (ruff check, ruff format --check, mypy --strict src, pytest -m "not integration"), then `pytest tests/unit` and `pytest tests/regressions` again with JUnit files | The sandbox-safe gate passes on the full commit in a clean runner, from the lockfile alone |
| `integration` | The owner's procedure: `docker compose --profile test build`, then `docker compose --profile test run --rm tests` (plus `-T`, the evidence directory and `PYTEST_ADDOPTS`, see below); `docker compose … down -v` always | The whole integration suite (PostgreSQL 17, the service roles, migrations, pause points, the stress test) passes on the commit, in the images built from it |
| `smoke` | `python3 scripts/smoke --docker docker --evidence artifacts/smoke.jsonl` | Two real processes over TCP: gateway → executor, authentication, refund, replay, approval, denial, the executor's token check, a transport failure and its reconciliation (`scripts/smoke`'s docstring lists every step) |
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

## Artifacts

Each job uploads `artifacts/` as `<job>-<commit sha>`, also when it fails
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
| | `services.log` | the application services' logs, named explicitly (`migrate`, `executor`, `app`, `tests`; sanitized, docs/LOGGING.md). Never `db`: PostgreSQL server logs are outside the C5 scope and are not exported (TASK-022, second external review R05) |
| | `exit-codes.txt` | `integration exit=…` |
| `smoke-<sha>` | `versions.txt` | commit, OS, Python 3, Docker, Compose |
| | `smoke.jsonl` | one JSON line per step: `step`, `result`, `status` or `exit_code`, `state`, `duration_ms`, `reason`; then `summary` |
| | `smoke-stderr.log` | after a failure only: the last 200 lines of the app and executor logs |
| | `exit-codes.txt` | `smoke exit=…` |
| `secret-scan-<sha>` | `versions.txt` | the gitleaks image, its digest, the number of commits scanned |
| | `gitleaks.log`, `gitleaks.json` | the scan output and the (redacted) findings report; `[]` when clean |
| | `exit-codes.txt` | `gitleaks exit=…` (0 clean, 1 leaks found) |

## Reading the evidence

- **Counts.** In a JUnit file, the `<testsuite>` element's `tests`, `failures`, `errors`
  and `skipped` attributes; the last line of each pytest log says the same
  (`N passed, M deselected in …`). For example:
  `python3 -c "import sys,xml.etree.ElementTree as E; s=E.parse(sys.argv[1]).getroot(); s=s if s.tag=='testsuite' else s[0]; print({k: s.get(k) for k in ('tests','failures','errors','skipped')})" integration-junit.xml`.
- **Exit codes.** `exit-codes.txt` in each artifact; a job is green only if every code is 0.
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

1. **Pin every action to a commit SHA** after the first green run. For each `uses:` line,
   replace the tag with the full 40-character commit SHA of the release it resolved to,
   keeping the tag as the comment, e.g. `uses: actions/checkout@<sha> # v4.x.y`. The SHA
   of a tag: `git ls-remote https://github.com/actions/checkout 'refs/tags/v4*'` (take the
   peeled `^{}` line of the exact release), or the release page on GitHub. Dependabot
   keeps SHA pins current (it updates the SHA and the comment). Update
   `tests/unit/test_ci_workflow.py::test_every_action_is_an_official_major_tag_with_a_comment`
   in the same change, to require a SHA with a version comment instead of a major tag.
2. **Branch protection** on `main`: require pull requests, require the four checks
   (`verify`, `integration`, `smoke`, `secret-scan`) to pass, block force pushes and
   deletions.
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
