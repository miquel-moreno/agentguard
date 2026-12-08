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
- Semantics: `deny` beats `require_approval` beats `allow`; no match → `deny(NO_MATCHING_RULE)`; any evaluation error → `deny(EVALUATION_ERROR)`; missing published policy → `deny(NO_POLICY)`.
- Forbidden: `eval`/`exec`, user-supplied regex, templates, network or DB access inside evaluation.

## Consequences
- Easy to test exhaustively and to explain in a review; no extra runtime component.
- Not general-purpose. If requirements outgrow the closed set (attribute-based rules across many resources), revisit with Cedar or OPA in a new ADR.
- The evaluator is pure and reused by the v0.2 policy lab for simulation.
