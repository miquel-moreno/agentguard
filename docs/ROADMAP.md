# Roadmap

Updated: 2026-12-08. Source of truth for phase status; task details live in `docs/STATUS.md`.

| Phase | Scope | Status |
|---|---|---|
| 0 Plan & environment | Plan, CapFence evaluation, hardened WSL2 environment, implementer guardrails | Done |
| 1 Foundation | T-001 bootstrap, T-003 architecture/threat model/ADRs; T-002 CI (deferred to Phase 4, needs the GitHub repo) | Done (CI pending) |
| 2 Vertical slice | Schema and roles, API-key auth and tenant isolation, policy evaluator, action requests, separate executor with single-use grants, human approvals, correlated append-only audit | Done when TASK-010 passes |
| 3 Security hardening | Reconciliation of UNKNOWN and expiry sweeper (T-011); revocation CLI and race tests with pause points (T-012); fault-injection matrix and hand-written scenario fixtures (T-013); read-only tools bypass the executor | Done when TASK-013 passes: T-011 (TASK-011), T-012 (TASK-012) and T-013 with read-only tools (TASK-013) done in code, pending their owner runs |
| **Checkpoint: independent external audit** | See below | Next: independent external audit (blocked until TASK-013 passes) |
| 4 Real agent + v0.1 | CI on GitHub Actions, real Claude agent example in `examples/` (including adversarial prompts), README quickstart, v0.1 release | Blocked by the checkpoint |
| v0.2 | Policy lab (publish/simulate/diff), minimal reviewer UI, audit hash chain | Later |

## Mandatory checkpoint between Phase 3 and Phase 4
When every Phase 3 task has passed (owner-run integration tests green and committed):
1. The Tech Lead explicitly notifies the product owner that an independent external audit is due.
2. The Tech Lead prepares a consolidated audit report: project status, implemented architecture versus design, technical decisions and ADRs, tests run and results, known limitations, open risks.
3. The Tech Lead explains how to share the complete repository with the auditor.
4. Phase 4 does not start until the audit findings have been reviewed and the product owner explicitly authorises continuing. The authorisation is recorded in this file with its date.
