# Threat model

Status: v1 (2026-12-08). Engineering reference, not a certification or audit.

## Assets
- Integrity of effects: refunds happen only when authorised, once, with the approved arguments.
- Tenant isolation of orders, requests, approvals and audit data.
- Integrity and completeness of the audit trail.
- Credentials: agent API keys, reviewer credentials, service token, database roles.

## Trust boundaries
| Element | Trust | Notes |
|---|---|---|
| Agent, LLM and any content it processes | Untrusted | May be mistaken or prompt-injected; can only submit requests |
| Agent API key | Authenticates the agent only | Holder can request actions within that agent's scope |
| Reviewer credential | Trusted to approve within its tenant and tools | Reviewer judgement can be wrong; misuse of a stolen reviewer credential is not prevented |
| Gateway, executor, PostgreSQL, host, operators | Trusted | Compromise of any of these is out of scope |

## Threats and controls
| # | Threat | Control | Evidence (test) |
|---|---|---|---|
| T1 | Agent calls an unregistered tool or escalates privileges | Registered tool allowlist, server-side scope, default deny | Unknown tool / out-of-scope tests |
| T2 | Cross-tenant access, including guessed IDs | Tenant from credential; tenant-scoped queries; composite FKs | Cross-tenant test for every resource and route |
| T3 | Prompt injection steers the agent | Model output treated as untrusted; deterministic policy; executor re-checks. No claim to detect injection | Adversarial demo with a real agent (examples/) |
| T4 | Malformed or ambiguous arguments (floats, NaN, unknown fields, duplicate keys, wrong currency) | Strict schema; integer minor units + currency; size limits | Validation tests incl. boundary amounts 49.99/50.00/50.01/200.00/200.01 |
| T5 | Approval tampering: execute different arguments than approved | Reviewers see the arguments parsed from the stored `args_canonical`, the single canonical form the executor reads and fingerprints; the executor receives only a grant id, reads immutable arguments from the DB and checks the recomputed fingerprint against both the request's and the grant's; the executor also re-checks the approval itself (missing or not `APPROVED` → `FAILED`, `action.integrity_error`); agent cannot reach the executor | Tampered `args_canonical` / grant fingerprint tests; approval deleted or altered before T4; detail `arguments` = stored canonical text (FAILED, no effect) |
| T6 | Approval replay or reuse | One approval per request (unique), decided once (`PENDING →` only; trigger); approve moves the request out of `PENDING_APPROVAL` in the same transaction, and a request gets at most one single-use grant, consumed atomically with the effect | Same grant twice; 20 concurrent calls with one grant → one refund; 10 concurrent approvals → one `APPROVED`, one grant, one refund |
| T7 | Self-approval or cross-tenant approval | Self-approval is structurally impossible: agents and reviewers are distinct principal types with distinct credentials, and only reviewer keys reach the approval routes (agent keys get 403). The reviewer's tenant and tool permission are checked when reading and re-checked inside T2 under the locks; another tenant's approval or an unpermitted tool gets the same 404 as an unknown id. Composite FK `(tenant_id, reviewer_id)` makes a cross-tenant reviewer impossible in the row itself | Reviewer authorization tests: other tenant / no tool permission → 404 on GET and approve; agent key → 403; no key → 401 (TASK-009) |
| T8 | TOCTOU: policy revoked or approval expired between decision and effect | The approval deadline bounds the effect, not only the decision: checked in T2, the grant is capped at it in T3, and re-checked inside the executor transaction (T4) under defined locks (ADR-002), together with the policy status | Approve after deadline → `EXPIRED`; deadline passing between T3 and T4 → `EXPIRED`, no refund; policy revoked before approve → `REVOKED`; revocation race tests |
| T9 | Duplicate submissions and races | Idempotency keys scoped to tenant+principal; changed payload under same key → 409; DB uniqueness | 20-way concurrency tests |
| T10 | Executor bypass | The executor is protected by its service token (constant-time comparison, required at startup, identical 401s) **and** by the validity of the single-use grant it is given; it accepts no arguments. Separate login `executor_app`; `gateway_app` cannot write refunds or orders. Network isolation (no published port, internal-only `backend` network) is defence in depth and is **not** assumed | Token tests (401, no DB change), privilege tests as the real logins, grant reuse/expiry tests |
| T11 | Lost responses or crashes produce double effects | Effect and grant consumption atomic; `UNKNOWN` + reconciliation; no blind retries | Fault-injection matrix |
| T12 | Policy, DB or audit unavailable | Fail closed before any effect | Failure-injection tests |
| T13 | Repudiation and audit tampering: an actor denies an action, or audit rows are changed, deleted or truncated | Every request state change is written with exactly one audit event in the same transaction, actor type and id recorded, one correlation id per request chain (also in `X-Correlation-Id` and the logs). Application roles have `INSERT` only (gateway also `SELECT`); since 0008 `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers raise 23514 `audit_events_append_only` for everyone, the owner included. `verify_chain` / `agentguard.cli.audit trace` replay each request's events through the state machine and flag gaps, extra or misplaced events, foreign actors and payload shapes. **Does protect against:** application roles and a compromised service login altering history; accidental `UPDATE`/`DELETE`/`TRUNCATE` by the owner; silent gaps or stray events in a chain (detected). **Does not protect against:** a malicious database superuser or owner, who can disable or drop the triggers, rewrite rows consistently, or delete a whole chain together with its request — there is no hash chain or external anchor yet (v0.2). No "immutable" claim | Owner `UPDATE`/`DELETE`/`TRUNCATE` → 23514; each app login → 42501; every scenario's chain verifies; a planted `action.executed` on a `DENIED` request → CLI exit 3; forbidden-key sweep over all stored payloads (TASK-010) |
| T14 | Secret or PII leakage | Synthetic data; keys stored hashed; structured logs without credentials; audit payloads never hold argument values, keys, hashes or tokens (`FORBIDDEN_PAYLOAD_KEYS`, unit-tested against the catalogue and swept over stored rows); log lines are fixed codes plus a validated or generated correlation id | Log review test; audit forbidden-key tests |
| T15 | Resource exhaustion | Request size and time limits; bounded evaluator; documented demo limits | Load test (v0.1 benchmark) |
| T16 | Supply chain | Locked dependencies, pinned images, CI scanning (T-002) | CI checks |

## Out of scope
Compromised trusted components or host; malicious DB administrator; stolen reviewer credentials used within their scope; denial of service beyond basic limits; side channels; production deployment hardening.

## References
OWASP Top 10 for Agentic Applications 2026 and OWASP AI Agent/MCP security guidance are used as checklists. The mapping is to be verified against the current pages before v0.1 (see `SOURCES.md`).
