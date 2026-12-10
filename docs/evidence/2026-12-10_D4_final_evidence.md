# Evidence — second-review condition D4: final evidence

| | |
|---|---|
| Condition | D4 (final evidence: an identified commit, a bounded diff from `071c378`, CI of the corrected commit, no gate weakened) of the second external review (`docs/audits/2026-12-09_phase3r_review_result.md` §5, item 4; `docs/ROADMAP.md`, "Second-review conditions") |
| Date | 2026-12-10 |
| Commit under proof | `2aa4350692d499e42e282f5806271b076f2c3691` (TASK-025, `main`) |
| CI run | #12, id `48510176430` (attempt 1), all four jobs green |
| Result | **PASS** |
| Recorded by | TASK-026, from the results recorded by the owner and the Tech Lead (nothing below was run by the agent) |

## 1. CI run #12 on `2aa4350`

- **Run.** CI run #12, id `48510176430` (attempt 1), on commit
  `2aa4350692d499e42e282f5806271b076f2c3691` (`main`).
- **Status.** All four jobs green. This is the first run whose `exit-codes.txt` lines are
  the commands' own statuses (pipefail, TASK-025; `docs/CI.md`, "Exit status (TASK-025)").
- **Review.** The owner downloaded the artifacts and the Tech Lead reviewed them. They
  contain no API key, token or password.

| Job | Recorded |
|---|---|
| `verify` | `make verify exit=0`, `pytest tests/unit exit=0`, `pytest tests/regressions exit=0`. JUnit unit: 2646 tests, 0 failures, 0 errors, 0 skipped. JUnit regressions: 7 tests, 0 failures, 0 errors. Python 3.12.16, uv 0.13.13, runner kernel 7.0.0-1018-aws |
| `integration` | `integration exit=0`. JUnit: 661 tests, 0 failures, 0 errors. `stress.json`: passed true, 200/200 iterations, no SQLSTATE errors. `postgres:17` repo digest `sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9`, image id `sha256:27aa017e1766f3ab3af3701c15f045b222603c679d06876caadc9d24f6093ade`. Tests image Python 3.12.16, uv 0.13.13. Docker 28.0.4, Compose 2.38.2 |
| `smoke` | `smoke exit=0`. 24 steps PASS plus a summary PASS (25 lines) |
| `secret-scan` | `gitleaks exit=0`. gitleaks v8.28.0, digest `sha256:cdbb7c955abce02001a9f6c9f602fb195b7fadc1e812065883f695d1eeaba854`. 33 commits scanned, "no leaks found", `gitleaks.json` = `[]` |

Artifact zip sha256 values, as downloaded by the owner:

| Artifact | sha256 |
|---|---|
| `verify` | `3e902e6516f8387a64f814bb603a62a1d699f48f81d3c12040d1e3a7b0038c09` |
| `integration` | `fd9e769c5e6cd1ff5decf38cc792ff5ee826255f47ddfc8582ab51c9f6eddc84` |
| `smoke` | `e62fba973203f7f3a734c8538761a07b3a516dd18e2696a5446a8d0167988280` |
| `secret-scan` | `dca9ddba2e8ba2ad70626f26cf474a31a7a0c89777ae04d6bd6c8164f5489cb3` |

## 2. Owner checks on the host before the push of `2aa4350`

- `ag-check test 025`: 661 passed, 0 failed.
- gitleaks v8.28.0 over the full history (29 commits): no leaks found, exit 0.

## 3. Second false positive, found before the push of `79de943`

The C8 evidence file quoted the idempotency-key fixture at
`docs/evidence/2026-12-09_C8.md:41` (commit `071c378`), and gitleaks flagged it as
`generic-api-key`.

- The owner triaged it as a false positive.
- It is ignored by exact fingerprint in `.gitleaksignore`, with a justification comment,
  in commit `79de943`.
- The allowlist (`.gitleaks.toml`) was not changed.

## 4. Commits since the reviewed snapshot `071c378`

| Commit | What it is |
|---|---|
| `32091e6` | TASK-022 (D1, D2) |
| `02c395c` | TASK-023 (D3) |
| `90bc230` | TASK-024, D3 evidence (docs) |
| `79de943` | `.gitleaksignore` |
| `2aa4350` | TASK-025, CI exit status |
| this task's commit | D4 evidence (docs only) |

## 5. No gate weakened

- Every test count only grew since `071c378`: unit 2243 → 2646, regressions 3 → 7,
  integration 640 → 661 (C8 evidence §6 on `071c378`; §1 above on `2aa4350`).
- No test was deleted or loosened in TASK-022, TASK-023, TASK-024 or TASK-025 (per their
  reports).
- The first audit's three reproductions (`tests/regressions/test_audit_reproductions.py`)
  still fail on `82b59b1` and pass on HEAD
  ([D1/D2 evidence](2026-12-09_D1_D2_regression_proofs.md)).
- The second review's reproductions fail on `071c378` and pass on HEAD: 2 PostgreSQL
  tests (R01) and 4 unit tests (R02)
  ([D1/D2 evidence](2026-12-09_D1_D2_regression_proofs.md)).
- The isolation proof passes on `02c395c`: p1, p2 and a–n PASS, summary PASS, `exit=0`
  ([D3 evidence](2026-12-09_D3_ip_isolation.md)).

## 6. Note on the recording commit

The commit that records this file adds documentation only; the reviewer receives
`git diff --name-status 2aa4350..<final>` to confirm it.
