# Evidence — second-review conditions D1 and D2: regression proofs

| | |
|---|---|
| Conditions | D1 (C4 / R01, + R06) and D2 (C4 / R02) of the second external review (`docs/audits/2026-12-09_phase3r_review_result.md` §5, items 1 and 2; `docs/ROADMAP.md`, "Second-review conditions") |
| Date | 2026-12-09 |
| Run by | the owner, on the host (Docker via sudo), following [`docs/RELEASE_CHECKLIST.md`](../RELEASE_CHECKLIST.md) section 9 |
| Commit under proof | `32091e68c96506bb2afe45a7c03a4524678bcebb` (TASK-022) |
| Tree | each proof was run from a clean tree on commit `32091e6` (the proof scripts also refuse untracked files) |
| Result | `regression-proof-db` PASS, `regression-proof --old 071c378` PASS, `regression-proof` against `82b59b1` still PASS, `ag-check test 022` 661 passed |
| Recorded by | TASK-023 (from the owner's recorded results; nothing below was run by the agent) |

## 1. D1 (R01): PostgreSQL regression against `071c378`

`bash scripts/regression-proof-db --docker "sudo docker"` (worktrees of `071c378` and
HEAD, Compose projects `agentguard-proof-old` and `agentguard-proof-head`). sudo's
`use_pty` stops jobs whose output is redirected, so it is run directly in the terminal or
through `script -q -e -c "…" FILE`, never with `> file` (`docs/RELEASE_CHECKLIST.md`).
Summary lines, verbatim:

```
regression-proof-db: old=071c378 head=32091e6 file=tests/regressions_db/test_r01_reservation_cancel.py
test_r01_a_rejected_reservation_never_relaxes_a_later_requests_t4  FAIL@071c378  PASS@HEAD
test_r01_an_expired_reservation_never_relaxes_a_later_requests_t4  FAIL@071c378  PASS@HEAD
regression-proof-db: pytest exit 1@071c378 0@HEAD
regression-proof-db: PASS (2 tests fail on 071c378 and pass on HEAD)
```

## 2. D2 (R02): unit regressions against `071c378`

`bash scripts/regression-proof --old 071c378 --file tests/regressions/test_review2_reproductions.py`.
Summary lines, verbatim:

```
test_r02_a_2xx_whose_id_or_body_is_malformed_is_not_confirmed  FAIL@071c378  PASS@HEAD
test_r02_a_2xx_with_an_unknown_or_internal_state_is_not_confirmed  FAIL@071c378  PASS@HEAD
test_r02_a_malformed_2xx_then_a_valid_replay_is_the_valid_result_same_key_and_body  FAIL@071c378  PASS@HEAD
test_r02_malformed_on_every_attempt_ends_not_confirmed_with_one_key_and_body  FAIL@071c378  PASS@HEAD
regression-proof: PASS (4 tests fail on 071c378 and pass on HEAD)
```

## 3. The first audit's regressions still hold (`82b59b1`)

`bash scripts/regression-proof` (default: `82b59b1`,
`tests/regressions/test_audit_reproductions.py`). Summary lines, verbatim:

```
test_h03_a_policy_without_scope_conditions_does_not_authorize_out_of_scope  FAIL@82b59b1  PASS@HEAD
test_m02_readiness_failure_keeps_the_exception_text_out_of_the_logs  FAIL@82b59b1  PASS@HEAD
test_m05_the_503_does_not_claim_that_nothing_was_recorded  FAIL@82b59b1  PASS@HEAD
regression-proof: PASS (3 tests fail on 82b59b1 and pass on HEAD)
```

## 4. Integration suite

`ag-check test 022` on `32091e6`: **661 passed, 0 failed** (2399 deselected).

## Not covered by this record

- D3 (C7 / R03, isolation by IP and port) is TASK-023: its evidence is the owner run of
  `scripts/demo-isolation-check` (`docs/DEMO.md`, step 6).
- D4 (final evidence: an identified commit, the diff from `071c378`, CI of the corrected
  commit, no gate weakened) comes after TASK-023.
