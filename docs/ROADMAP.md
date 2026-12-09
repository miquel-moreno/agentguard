# Roadmap

Updated: 2026-12-09. Source of truth for phase status; task details live in `docs/STATUS.md`.

| Phase | Scope | Status |
|---|---|---|
| 0 Plan & environment | Plan, CapFence evaluation, hardened WSL2 environment, implementer guardrails | Done |
| 1 Foundation | T-001 bootstrap, T-003 architecture/threat model/ADRs; T-002 CI (moved to Phase 3R, gate C8) | Done (CI pending, now in Phase 3R) |
| 2 Vertical slice | Schema and roles, API-key auth and tenant isolation, policy evaluator, action requests, separate executor with single-use grants, human approvals, correlated append-only audit | Done when TASK-010 passes |
| 3 Security hardening | Reconciliation of UNKNOWN and expiry sweeper (T-011); revocation CLI and race tests with pause points (T-012); fault-injection matrix and hand-written scenario fixtures (T-013); read-only tools bypass the executor | Implemented — external audit 2026-12-08 on `82b59b1`: **NO APTO**, remediation open |
| **Checkpoint: independent external audit** | See below | Held 2026-12-08 on `82b59b1`: **NO APTO** |
| **3R Audit remediation** | Gates C1–C8 of the audit (see "Phase 3R gates"), including private CI (T-002, gate C8, moved here from Phase 4), reproducibility and a real two-process smoke | **All gates C1–C8 PASS** (C1 TASK-014; C2 TASK-016; C3 TASK-015; C4 TASK-017; C5 TASK-018; C6 TASK-019; C7 TASK-020; C8 TASK-021 + owner actions, commit `b3bef37`). Next: focused second external review |
| 4 Real agent + v0.1 | Real Claude agent example in `examples/` (including adversarial prompts), README quickstart, v0.1 release | **Blocked** until the second external review passes and the Product Owner explicitly authorises it (see the checkpoint) |
| v0.2 | Policy lab (publish/simulate/diff), minimal reviewer UI, audit hash chain | Later |

## Mandatory checkpoint between Phase 3 and Phase 4
When every Phase 3 task has passed (owner-run integration tests green and committed):
1. The Tech Lead explicitly notifies the product owner that an independent external audit is due.
2. The Tech Lead prepares a consolidated audit report: project status, implemented architecture versus design, technical decisions and ADRs, tests run and results, known limitations, open risks.
3. The Tech Lead explains how to share the complete repository with the auditor.
4. Phase 4 does not start until the audit findings have been reviewed and the product owner explicitly authorises continuing. The authorisation is recorded in this file with its date.

### Outcome (2026-12-08)
- **Result: NO APTO** for Phase 4, on snapshot `82b59b1` (TASK-013). 0 critical, 3 high (H01–H03), 8 medium (M01–M08), 5 low (B01–B05), 3 informative (I01–I03) findings.
- Request (Tech Lead's consolidated report, Spanish): [`docs/audits/2026-12-08_phase3_audit_request.md`](audits/2026-12-08_phase3_audit_request.md).
- Result (external audit, Spanish): [`docs/audits/2026-12-08_phase3_audit_result.md`](audits/2026-12-08_phase3_audit_result.md); findings in §4, gates C1–C8 in §8.
- Remediation (Phase 3R) and private CI are authorised as remediation work; this is **not** an approval of Phase 4.

Phase 4 starts only after **all** of the following; the authorisation will be recorded here with its date and commit:
1. gates C1–C8 are PASS on a new, identified commit;
2. a focused second external review of the changes and evidence has taken place;
3. the Product Owner has explicitly authorised Phase 4.

Status 2026-12-09: condition 1 met (C1–C8 PASS, last commit `b3bef37`); conditions 2 and 3
open.

Phase 4 authorisation: not given.

## Product Owner decisions (2026-12-08)
- **C2 / H02 (time contract): option A.** A grant or approval is valid if it was valid at the authorization linearization point:
  - the point is the final check inside T4, after all locks are held, measured with the database clock;
  - the effect and the grant consumption happen atomically in the same transaction after that point;
  - commit visibility may follow the deadline by the commit latency;
  - the gap between check and write must be minimized;
  - we do **not** claim "no commit after the deadline".
- **C4 / M01 (economic limit): option B.** The approval and deny thresholds apply to the **cumulative amount per order**: already refunded + in-flight authorized + the new amount. It is not per action. It must be enforced again in T4 under the order lock.

## Phase 3R gates
Gates from §8 of the audit result. A gate is PASS only with evidence on an identified commit.

| Gate | Findings | Planned task | Status |
|---|---|---|---|
| C1 | H01 (+ B03) | TASK-014 | **PASS** — commit `371bd120a6a0e5a4cf2106531b042f484072ea91` (TASK-014) |
| C2 | H02 + B04 | TASK-016 | **PASS** — commit `0edcb60940c94d53c47f5ba9fd5e553236de5b5e` (TASK-016) |
| C3 | H03 + M06 | TASK-015 | **PASS** — commit `dc8128f5679461cf2c7c422a8dafeaccfeffdcab` (TASK-015) |
| C4 | M01 + M05 | TASK-017 | **PASS** — commit `9cb340a0aef1ebae406d1c4fc9b9166a200a1a58` (TASK-017) |
| C5 | M02 | TASK-018 | **PASS** — commit `385cb7f1fc5a7f57aeeb88fba72fec22287276e8` (TASK-018) |
| C6 | M03 + M04 | TASK-019 | **PASS** — commit `57e3ada787a0afd699dafa32c80179a71502db43` (TASK-019) |
| C7 | M07 + M08 | TASK-020 | **PASS** — commit `32d888317a40c93f49e405d404c2945b48be23f6` (TASK-020); evidence: [isolation probe, 2026-12-09](evidence/2026-12-09_C7_isolation_probe.md); integration run passed (`ag-check test 020`, 640 integration tests, commit `32d8883`) |
| C8 | CI, reproducibility, real two-process smoke | TASK-021 (+ owner actions) | **PASS** — commit `b3bef37005704cc77d8b8fd00eabad4ed14bedbe` (TASK-021 `33d2269` + `.mailmap`/`.gitleaksignore`); evidence: [C8, 2026-12-09](evidence/2026-12-09_C8.md) (regression proof, smoke, host secret scan, CI run `48366871962` all PASS) |

**All gates C1–C8 are PASS** (last commit `b3bef37`). Next: the focused second external
review of C1–C8 and their evidence. Phase 4 stays **blocked** until that review passes and
the Product Owner explicitly authorises it; the date and commit will be recorded here then.
