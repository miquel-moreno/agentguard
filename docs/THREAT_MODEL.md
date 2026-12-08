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
| T5 | Approval tampering: execute different arguments than approved | Executor receives only a grant id, reads immutable arguments from the DB and checks the recomputed fingerprint against both the request's and the grant's; agent cannot reach the executor | Tampered `args_canonical` / grant fingerprint tests (FAILED, no effect, `action.integrity_error`) |
| T6 | Approval replay or reuse | Single-use grant consumed atomically with the effect, in the same transaction | Same grant twice; 20 concurrent calls with one grant → one refund |
| T7 | Self-approval or cross-tenant approval | Reviewer must be in tenant, authorised for tool, not the requester | Reviewer authorization tests |
| T8 | TOCTOU: policy revoked or approval expired between decision and effect | Re-validation inside the executor transaction under defined locks (ADR-002) | Revocation and expiry race tests |
| T9 | Duplicate submissions and races | Idempotency keys scoped to tenant+principal; changed payload under same key → 409; DB uniqueness | 20-way concurrency tests |
| T10 | Executor bypass | The executor is protected by its service token (constant-time comparison, required at startup, identical 401s) **and** by the validity of the single-use grant it is given; it accepts no arguments. Separate login `executor_app`; `gateway_app` cannot write refunds or orders. Network isolation (no published port, internal-only `backend` network) is defence in depth and is **not** assumed | Token tests (401, no DB change), privilege tests as the real logins, grant reuse/expiry tests |
| T11 | Lost responses or crashes produce double effects | Effect and grant consumption atomic; `UNKNOWN` + reconciliation; no blind retries | Fault-injection matrix |
| T12 | Policy, DB or audit unavailable | Fail closed before any effect | Failure-injection tests |
| T13 | Audit manipulation | Insert-only privileges for application roles; DB admin out of scope; no "immutable" claim | Privilege tests |
| T14 | Secret or PII leakage | Synthetic data; keys stored hashed; structured logs without credentials | Log review test |
| T15 | Resource exhaustion | Request size and time limits; bounded evaluator; documented demo limits | Load test (v0.1 benchmark) |
| T16 | Supply chain | Locked dependencies, pinned images, CI scanning (T-002) | CI checks |

## Out of scope
Compromised trusted components or host; malicious DB administrator; stolen reviewer credentials used within their scope; denial of service beyond basic limits; side channels; production deployment hardening.

## References
OWASP Top 10 for Agentic Applications 2026 and OWASP AI Agent/MCP security guidance are used as checklists. The mapping is to be verified against the current pages before v0.1 (see `SOURCES.md`).
