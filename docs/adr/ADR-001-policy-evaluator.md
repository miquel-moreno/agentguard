# ADR-001: Bounded in-house policy evaluator

Status: accepted · Date: 2026-12-08

## Context
v0.1 policies are thresholds and scopes per tenant and tool (for example: allow refunds up to 50.00 EUR, require approval up to 200.00 EUR, deny above). Decisions must be deterministic, explainable with a reason code, versioned and testable without a running service.

## Options
1. **In-house bounded evaluator**: policies are typed data validated by Pydantic; a finite set of conditions; no expressions.
2. **OPA/Rego**: mature and expressive; adds a sidecar, a second language, availability handling and a larger surface to explain.
3. **Cedar**: strong formal semantics; Python bindings not yet evaluated for maturity.

## Decision
Option 1.

- Policy document: JSON validated with `extra="forbid"`; published versions are immutable and identified by id + SHA-256 of a canonical form.
- Conditions (closed set): `tool_is`, `amount_lte`, `amount_gt`, `currency_eq`, `subject_in_scope`, `resource_tenant_matches`. Amounts are integer minor units.
- Effects: `allow`, `require_approval`, `deny`. A rule whose `tool_is` names a read-only tool (`ToolSpec.read_only` in `agentguard.domain.tools`; today `orders.read`) may only be `allow` or `deny`: `require_approval` for it is a validation error (`approval_for_read_only_tool`), so a stored policy containing such a rule is invalid and T1 denies `POLICY_INVALID` (TASK-014, finding B03 of the external audit 2026-12-08; see ADR-002, read-only tools).
- **Non-configurable guard (TASK-015, external audit 2026-12-08 finding H03, gate C3).** Before any rule is evaluated, `evaluate` (the single entry point; T1 reaches it through `persistence.policies.decide`) checks two invariants: the resource belongs to the caller's tenant (`resource_tenant_matches`) and its subject is inside the agent's scope (`subject_in_scope`), both exactly `True`. If either fails the decision is `deny`, reason code `RESOURCE_OUT_OF_SCOPE`, `rule_id` null, the policy version and hash as for any decision. One response for both causes and for a nonexistent order: it reveals neither which check failed nor whether the order exists. It applies to every tool and effect (`allow`, `require_approval`, read-only), and no policy can widen it: before TASK-015 a valid policy with only `tool_is` let an agent act on another customer's order in the same tenant. `RESOURCE_OUT_OF_SCOPE` is a reserved system reason code (a rule using it makes the document invalid). The `subject_in_scope` and `resource_tenant_matches` conditions stay valid in the DSL for compatibility (the seeded v1 document and its hash are unchanged) but are **redundant**: when a rule is evaluated both facts are already true. Order of the fail-closed outcomes: `NO_POLICY` / `POLICY_INTEGRITY_ERROR` / `POLICY_INVALID` (the document) → `RESOURCE_OUT_OF_SCOPE` (the guard) → rules. T4 re-checks the scope at the linearization point (ADR-002, "Scope revalidation").
- **Cumulative amount per order (TASK-017, external audit 2026-12-08 finding M01, gate C4, Product Owner decision C4 = B).** For `refund.create` (`agentguard.domain.tools.CUMULATIVE_AMOUNT_TOOL`) the amount conditions `amount_lte` / `amount_gt` compare the order's **cumulative** amount, not the call's: `cumulative_minor = orders.refunded_minor + the amounts of the other refund.create requests on the order in PENDING_APPROVAL, AUTHORIZED, EXECUTING or UNKNOWN + this request's amount`. `UNKNOWN` counts (its effect may exist); `DENIED`, `REJECTED`, `EXPIRED`, `REVOKED`, `FAILED` do not, and `SUCCEEDED` counts once, through `refunded_minor`. So splitting a refund into allow-sized pieces no longer avoids approval: with the seeded limits A = 5000 and P = 20000, the second 5000 on one order needs approval and anything that takes the order's cumulative amount above 20000 is denied. The fact reaches the evaluator as `Facts.cumulative_minor: int | None`, computed by T1 under the order's advisory lock (ADR-002, "Cumulative limit"). **Fail closed:** for `refund.create`, a missing value (`None`), a non-integer, or one below the call's own amount is `deny EVALUATION_ERROR` (logged as a fixed message, no value); there is never a fallback to the call's amount. Other tools ignore the fact (`orders.read` is unaffected). The order is: document checks → tenant/scope guard → cumulative fact check → rules. Not changed: the DSL (no new condition), the seeded v1 document and its hash, the reason codes the rules return. A policy that only wants per-call limits cannot express them for `refund.create` any more; that is intended (decision C4 = B).
- Semantics: `deny` beats `require_approval` beats `allow`; no match → `deny(NO_MATCHING_RULE)`; any evaluation error → `deny(EVALUATION_ERROR)`; missing published policy → `deny(NO_POLICY)`.
- System reason codes, reserved: `NO_MATCHING_RULE`, `EVALUATION_ERROR`, `NO_POLICY`, `POLICY_INVALID`, `POLICY_INTEGRITY_ERROR`, `RESOURCE_OUT_OF_SCOPE`.
- Forbidden: `eval`/`exec`, user-supplied regex, templates, network or DB access inside evaluation.

## Consequences
- Easy to test exhaustively and to explain in a review; no extra runtime component.
- Not general-purpose. If requirements outgrow the closed set (attribute-based rules across many resources), revisit with Cedar or OPA in a new ADR.
- The evaluator is pure and reused by the v0.2 policy lab for simulation.
