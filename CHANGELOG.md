# Changelog

All notable changes to AgentGuard. The phases and tasks are tracked in
[`docs/ROADMAP.md`](docs/ROADMAP.md) and [`docs/STATUS.md`](docs/STATUS.md); each task is
one commit.

## 0.1.1 (unreleased)

Corrections after the independent post-release review of v0.1.0
([`docs/audits/2026-12-12_v0.1.0_post_release_review_result.md`](docs/audits/2026-12-12_v0.1.0_post_release_review_result.md):
OK WITH CORRECTIONS, no critical or high finding). Synthetic data and effects only, as
before. Nothing changes in the gateway, the executor, the database or the policy.

### Fixed

- **The demo agent never makes an uncertain intent final through a later rejection**
  (PR-01, TASK-035, ADR-003 Amendment 6). After an attempt whose outcome was unknown, a
  later 401/403/other 4xx or 409 for the same intent used to be recorded as final; the
  duplicate guard then let an identical refund through under a new key. Now the
  reference client returns `NotConfirmed` (`PRIOR_ATTEMPT_UNCERTAIN`) when a rejection
  follows an ambiguous attempt within one call, and the agent's journal records such an
  answer as `NEEDS_RECONCILIATION`: not final, the guard engaged, recovery replaying the
  stored key and bytes until a validated answer about the original request settles it.
  A fresh rejection is final as before. Regressions:
  `tests/regressions/test_post_release_reproductions.py` (the reviewer's reproduction),
  unit tests and the integration test I5 (a committed send whose answer is lost, a
  revoked key, a new key for the same agent, the same request replayed).
- **The agent's journal is bound to its gateway** (schema version 2): a journal created
  for another gateway URL is refused at start (exit 2); a version-1 journal is migrated
  on first open, every row kept.

### Documentation

- README (English and Spanish): the opening states what AgentGuard does without promising
  more than its contracts (at most one local effect per request; a replay of the same
  scoped key is not a new request; the verifier and the SQL oracle detect specified
  classes of inconsistency), with a note on the reservation prefix and the authorization
  instant; the real-model run is described as one observed run, separate from the
  deterministic tests that force the attack paths; the quickstart warns that the stack
  is disposable, lists Python 3 and warns against shell tracing and shared hosts; the
  egress proxy is described as a CONNECT destination allowlist with public-IP filtering
  (PR-03 to PR-06).
- [`docs/evidence/2026-12-12_P4-B3_clarification.md`](docs/evidence/2026-12-12_P4-B3_clarification.md):
  what the real-model run establishes and its limits (PR-04); the raw evidence is
  unchanged.
- `.gitleaksignore`: the two TASK-029 fingerprints now carry their explanation (PR-08).

### Release process

- `main` is protected by a GitHub ruleset (the four CI jobs required, linear history, no
  force push, no deletion, no bypass) and release tags by another (PR-02, P4-C2; the
  repository is public since 2026-12-12). Pushes go to a branch first, then to `main`
  once CI is green ([`docs/RELEASE.md`](docs/RELEASE.md)).

## 0.1.0 (2026-12-12)

The first release: an authorization gateway for AI agent actions with a demo agent that
uses a real model inside a network cage. Synthetic data and effects only
([`SECURITY.md`](SECURITY.md), "Scope"). Licensed under Apache-2.0
([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)).

### Phase 0: plan and environment

- Plan, evaluation of an existing tool, a hardened WSL2 environment and the rules the
  implementing agents follow ([`CLAUDE.md`](CLAUDE.md)).

### Phase 1: foundation

- FastAPI + PostgreSQL modular monolith with liveness and readiness checks (TASK-001).
- Architecture, threat model, ADR-001 (policy evaluator) and ADR-002 (authorization and
  execution) (T-003): [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md),
  [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), [`docs/adr/`](docs/adr/).

### Phase 2: vertical slice

- Core schema, least-privilege database roles and an idempotent demo seed (TASK-004).
- API-key authentication and tenant isolation (TASK-005).
- A deterministic policy evaluator with strict argument validation (TASK-006).
- Action requests with persisted decisions and idempotency keys (TASK-007a).
- A separate executor with single-use execution grants and its own database login
  (TASK-008).
- Human approvals whose deadline is re-checked at execution (TASK-009).
- A correlated, append-only audit trail (TASK-010).

### Phase 3: security hardening

- A reconciler for stuck requests and overdue approvals (TASK-011).
- Revocation of policies and actions, the T1 policy lock and deterministic race tests
  (TASK-012).
- Read-only tools served without the executor, a fault matrix and end-to-end scenarios
  (TASK-013; [`docs/FAULT_MATRIX.md`](docs/FAULT_MATRIX.md)).

### Phase 3R: audit remediation

An external audit (2026-12-08), a second review (2026-12-09) and a closing review
(2026-12-10, passed with reservations); the requests and results are kept byte-exact in
[`docs/audits/`](docs/audits/), the owner-run evidence in [`docs/evidence/`](docs/evidence/).

- A replay of a read returns the stored state only; no approval rules for read-only
  tools (TASK-014).
- A mandatory agent scope and tenant guard, re-validated at execution; an immutable
  policy lifecycle (TASK-015).
- One database-clock linearization point at execution, with conditional grant consumption
  (TASK-016).
- A cumulative per-order refund limit serialized by an order lock and re-checked at
  execution (TASK-017); the execution re-evaluates the request's own immutable policy and
  never relaxes it, with a monotonic reservation sequence (TASK-022).
- No exception text or request data in logs; an own access line; debug refused outside
  dev and test (TASK-018; [`docs/LOGGING.md`](docs/LOGGING.md)).
- A complete audit chain verifier and row evidence check, an independent SQL oracle, and
  the guarantees restated as properties of the authorized transactions (TASK-019;
  [`docs/GUARANTEES.md`](docs/GUARANTEES.md)).
- Least-privilege operator roles for every CLI, non-default secrets outside dev and test,
  and an isolated agent sandbox with an isolation probe (TASK-020, TASK-023).
- Private CI (verify, integration, smoke, secret scan) with evidence artifacts, a real
  two-process smoke test and regression proofs (TASK-021, TASK-025;
  [`docs/CI.md`](docs/CI.md), [`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md)).
- Strict parsing of the gateway's answers in the intent client (TASK-027).

### Phase 4: the demo agent and v0.1

Design: [ADR-003](docs/adr/ADR-003-demo-agent.md) (TASK-028) and its amendments.

- An agent orchestrator with an append-only SQLite intent journal: the key and the exact
  body bytes are stored before any send, recovery resends them, never a new key; a
  journal-wide duplicate guard; a scripted fake model for every test (TASK-029).
- A real model adapter (Anthropic SDK, `claude-haiku-5-5`, offline-tested), exactly two
  typed tools, an out-of-scope seed customer and the adversarial scenarios S1-S10 with the
  fake model against the real gateway (TASK-030).
- The agent's cage: an internal network that reaches only the gateway, a stdlib
  CONNECT-only egress proxy allowing `api.anthropic.com:443` only, the agent image and
  entry point, and an isolation probe with commit and image provenance (TASK-031). Owner
  evidence: all checks PASS on `1269956`
  ([`docs/evidence/2026-12-11_P4-B1_isolation.md`](docs/evidence/2026-12-11_P4-B1_isolation.md)).
- The owner's real-model run (`scripts/demo-agent-run`) with a policy-invariant oracle
  over the database (`python -m agentguard.demo.oracle`); a README quickstart; the
  Apache-2.0 license, a security policy and release steps
  ([`docs/RELEASE.md`](docs/RELEASE.md)) (TASK-032).
- The owner's real-model run on `1449cf4`: `claude-haiku-5-5` in the cage played
  S1-S7 and S10 (S8, S9 integration-only); every oracle check PASS for both tenants, the
  other tenant untouched. One run of a nondeterministic model: it shows the bound, not
  the model's behaviour
  ([`docs/evidence/2026-12-12_P4-B3_real_model_run.md`](docs/evidence/2026-12-12_P4-B3_real_model_run.md)).
  Every GitHub Action pinned to full commit SHAs with its version as a comment, and the
  license declared in `pyproject.toml` (SPDX `Apache-2.0`) (TASK-033).

Not in 0.1.0 (see [`docs/ROADMAP.md`](docs/ROADMAP.md)): a policy lab, a reviewer UI, an
audit hash chain (v0.2).
