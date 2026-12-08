# Architecture

Status: accepted for v0.1 (2026-12-08). Decisions with alternatives live in `adr/`.

## Purpose
AgentGuard sits between an AI agent and the tools that cause real-world effects. The agent may only *propose* a structured action; AgentGuard authenticates the caller, validates the request, applies a deterministic policy, optionally obtains a human approval, and only then lets a protected executor perform the effect. Every step is recorded.

Demo domain: customer-support refunds on synthetic orders. No real money, customers or payment providers.

## Components

```mermaid
flowchart LR
  subgraph untrusted[Untrusted]
    A[Agent / LLM]
  end
  subgraph trusted[Trusted within the threat model]
    G[gateway] --> DB[(PostgreSQL)]
    G -->|grant_id + service token| X[executor]
    X --> DB
  end
  R[Reviewer] -->|reviewer credential| G
  O[Owner / operator CLI] -->|policy_admin role| DB
  A -->|agent API key| G
```

| Component | Responsibility | Credentials it holds |
|---|---|---|
| gateway (FastAPI) | AuthN, tenant resolution, schema validation, policy decision, approvals, grant issuance, audit, reconciliation | `gateway_app` DB role, service token to call the executor |
| executor | Performs the effect in one transaction after independently re-checking the authorization and business state | `executor_app` DB role |
| PostgreSQL | Source of truth; enforces immutability, uniqueness and role privileges | — |
| operator CLI | Minimal admin actions (policy/action revocation) in v0.1 | `policy_admin` DB role |

The gateway and executor share one codebase and image (modular monolith) but run as separate processes with separate credentials. The executor is reachable only on the internal Compose network and publishes no port.

## Code layout (target)
```
src/agentguard/
  api/          HTTP routers (agent, reviewer, health)
  domain/       pure logic: canonicalisation, fingerprints, policy evaluator, state machine
  persistence/  SQLAlchemy models, repositories, transactions
  executor/     executor service entrypoint and refund handler
  cli/          operator commands
```
Pure domain code has no I/O and is unit-tested without a database.

## Request lifecycle
1. **Receive** (`POST /v1/actions`): principal and tenant come from the credential, never from the body. Tool must be registered; arguments are validated against a strict schema (unknown fields rejected, money as integer minor units plus ISO currency, no floats). Idempotency key is checked.
2. **Decide**: the published policy version for the tenant is evaluated → `DENIED`, `PENDING_APPROVAL` or `AUTHORIZED`, with a reason code, policy version id and hash.
3. **Approve** (if required): an authenticated reviewer of the same tenant, authorised for the tool and not the requester, approves or rejects. Single conditional transition.
4. **Issue grant**: a single-use, short-lived execution grant bound to the request fingerprint.
5. **Execute** (one transaction in the executor): re-check grant, fingerprint, approval, policy status and business constraints; apply the effect; consume the grant; record the outcome.
6. **Report / reconcile**: the gateway returns the result; a lost response becomes `UNKNOWN` and is resolved from the database.

See ADR-002 for the exact checks, locks and transactions.

## State machine
```
RECEIVED → DENIED | PENDING_APPROVAL | AUTHORIZED
PENDING_APPROVAL → AUTHORIZED | REJECTED | EXPIRED | REVOKED
AUTHORIZED → EXECUTING | EXPIRED | REVOKED
EXECUTING → SUCCEEDED | FAILED | REVOKED | UNKNOWN
UNKNOWN → SUCCEEDED | FAILED | EXPIRED        (reconciliation only)
```
`FAILED` means a confirmed business rejection (for example insufficient refundable balance). Transitions are conditional updates and are also enforced by a database trigger.

## Data model (initial)
`tenants`, `agent_principals`, `reviewer_principals`, `agent_subject_scopes`, `tool_definitions`, `policy_versions`, `action_requests`, `decisions`, `approvals`, `execution_grants`, `audit_events`, `orders`, `refunds`.

Key constraints: unique `(tenant_id, principal_id, idempotency_key)`; unique `refunds.action_request_id`; unique `execution_grants.action_request_id`; `CHECK (refunded_minor <= total_minor)`; composite foreign keys carry `tenant_id`.

## Database roles
| Role | Can | Cannot |
|---|---|---|
| `migrator` | DDL (migrations only) | Used by any running service |
| `gateway_app` | Read identity/tools/policies/orders; insert requests, decisions, approvals, grants, audit; update only state/status columns | Update orders, insert refunds, update or delete audit events, update policy status |
| `executor_app` | Read requests, approvals, grants, policies, orders; update grant status, request state, `orders.refunded_minor`; insert refunds and audit | Change policies or approvals |
| `policy_admin` | Update `policy_versions.status`; insert audit | Anything effectful |

Immutable request content (arguments, fingerprint, policy version) is protected by column-level privileges.

## Guarantees and non-guarantees
- At most one application of the local transactional effect per authorization; exactly one if the executor transaction commits.
- No exactly-once guarantee for external systems. Future external tools need provider idempotency or explicit reconciliation; `UNKNOWN` stays `UNKNOWN` until verified.
- No authorization bypass by the agent within the threat model in `THREAT_MODEL.md`. A compromised gateway, executor, database or host is out of scope.

## Out of scope for v0.1
Policy publication API, simulation and diff (v0.2), web UI, MCP proxy, arbitrary HTTP/SQL/shell tools, real payments, SSO, Kubernetes, queues.
