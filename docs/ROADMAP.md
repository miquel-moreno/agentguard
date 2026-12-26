# Roadmap

Updated: 2026-12-13. Source of truth for phase status; task details live in `docs/STATUS.md`.

| Phase | Scope | Status |
|---|---|---|
| 0 Plan & environment | Plan, CapFence evaluation, hardened WSL2 environment, implementer guardrails | Done |
| 1 Foundation | T-001 bootstrap, T-003 architecture/threat model/ADRs; T-002 CI (moved to Phase 3R, gate C8) | Done (CI pending, now in Phase 3R) |
| 2 Vertical slice | Schema and roles, API-key auth and tenant isolation, policy evaluator, action requests, separate executor with single-use grants, human approvals, correlated append-only audit | Done when TASK-010 passes |
| 3 Security hardening | Reconciliation of UNKNOWN and expiry sweeper (T-011); revocation CLI and race tests with pause points (T-012); fault-injection matrix and hand-written scenario fixtures (T-013); read-only tools bypass the executor | Implemented — external audit 2026-12-08 on `82b59b1`: **NO APTO**, remediation open |
| **Checkpoint: independent external audit** | See below | Held 2026-12-08 on `82b59b1`: **NO APTO** |
| **3R Audit remediation** | Gates C1–C8 of the audit (see "Phase 3R gates"), including private CI (T-002, gate C8, moved here from Phase 4), reproducibility and a real two-process smoke | **Closed (2026-12-10).** All gates C1–C8 PASS on `b3bef37` (C1 TASK-014; C2 TASK-016; C3 TASK-015; C4 TASK-017; C5 TASK-018; C6 TASK-019; C7 TASK-020; C8 TASK-021 + owner actions). Second external review 2026-12-09 on `071c378`: **NO APTO** (C4, C7 FAIL); remediation: "Second-review conditions" D1–D4 all PASS (TASK-022 to TASK-026; D4 on `2aa4350`, CI run `48510176430`). Closing review 2026-12-10 on `b3aa879`: **APTO CON RESERVAS** (see "Closing review (2026-12-10)") |
| 4 Real agent + v0.1 | Real Claude agent example in `examples/` (including adversarial prompts), README quickstart, v0.1 release | **Complete (2026-12-12)**; P4-C2 **Done** (owner, 2026-12-12: rulesets on `main` and on the release tags, see P4-C2); P4-C1 per the owner's v0.1.0 release record ([`RELEASE.md`](RELEASE.md) §3). Post-release review 2026-12-12: OK WITH CORRECTIONS, corrected in TASK-035 (v0.1.1; see "Post-release review (2026-12-12)") — real-model run on `1449cf4`: 8 scenarios, oracle all PASS, no violation of the listed invariants detected in the final snapshot ([evidence](evidence/2026-12-12_P4-B3_real_model_run.md), [limits](evidence/2026-12-12_P4-B3_clarification.md)); TASK-032 done (`1449cf4`); TASK-033 done (evidence, SHA pins, license metadata, CHANGELOG 0.1.0 dated; its commit is the v0.1.0 tag target). History: authorized by the Product Owner on `b3aa879`, with the closing review's reservations as acceptance criteria (see "Phase 4 acceptance criteria (from the closing review)"); TASK-027 done (`590476b`); design: [ADR-003](adr/ADR-003-demo-agent.md) (TASK-028, `a8f8062`; Amendment 1 in TASK-029); TASK-029 done (P4-A2, `28b7493`); TASK-030 done (P4-A3, `6d007c3`; Amendment 2); TASK-031 done (P4-B1/P4-B2 implementation, the agent's cage; Amendment 3; `1269956`; probe evidence all PASS); TASK-032 done (real-model runner and oracle, README, release files; Amendment 4; `1449cf4`); TASK-033 done (owner real-model run recorded, SHA pins, license metadata; Amendment 5; see "Phase 4 plan (ADR-003)") |
| 5 v0.2 | Reviewer console (Spanish and English), sealed audit trail with signed checkpoints, small read-only Policy Lab; public name Actarven at publication | **In progress** — [ADR-004](adr/ADR-004-reviewer-console.md) Accepted with Amendments 1 to 6; checkpoint 1 held 2026-12-13 on `51c8fe7`: **APTO CON CORRECCIONES**; TASK-039 (console skeleton) committed, `96cd3f8`; TASK-040 (browser tests) committed, `47c066a`; TASK-041 (reviewer accounts) committed, `616a326`; TASK-042 (sign-in and sessions) committed, `7312afa`; TASK-043 (queue and decision screen, read-only) committed, `4f0f4d5` (owner run green, CI 4/4); TASK-044 (approve and reject) implemented, owner run pending; next checkpoint 2 (V2-I2 and the approval part of V2-I3), then TASK-045; see "Phase 5 — v0.2" |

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

Status 2026-12-09: condition 1 met (C1–C8 PASS, last commit `b3bef37`); condition 2 held,
see below (NO APTO); condition 3 open. Second-review conditions: D1–D4 PASS (D1, D2
`32091e6`; D3 `02c395c`; D4 `2aa4350`, CI run `48510176430`). Next: the focused closing
review of C4 and C7 (second review §5, last paragraph). Phase 4 stays **blocked** until
that review and the Product Owner's explicit authorisation, recorded with date and commit.

Status 2026-12-10: **conditions 1–3 met.** (1) C1–C8 PASS (`b3bef37`), with the
second-review conditions D1–D4 PASS; (2) the second external review (2026-12-09,
`071c378`) and its focused closing review (2026-12-10, `b3aa879`: **APTO CON RESERVAS**,
see "Closing review (2026-12-10)") have taken place; (3) the Product Owner has
explicitly authorised Phase 4:

> **Phase 4 authorization — 2026-12-10, on commit `b3aa879`:** "Autorizo iniciar la Fase 4 con las reservas del dictamen de cierre como criterios de aceptación." (Product Owner, Miquel Moreno)

The reservations are tracked as "Phase 4 acceptance criteria (from the closing review)".

### Second external review (2026-12-09)
- **Result: NO APTO** for Phase 4, on snapshot `071c378`. Six gates PASS; **C4 FAIL**
  (functional: R01, plus the client's R02) and **C7 FAIL** (sufficiency of the network
  evidence: R03). No redesign needed; the corrections are bounded. New findings: R01 high,
  R02–R04 medium, R05–R06 low, R07 informative.
- Request (Tech Lead, Spanish): [`docs/audits/2026-12-09_phase3r_review_request.md`](audits/2026-12-09_phase3r_review_request.md).
- Result (external reviewer, Spanish): [`docs/audits/2026-12-09_phase3r_review_result.md`](audits/2026-12-09_phase3r_review_result.md); gates in §1, findings in §3, the closed list of conditions in §5.
- The four conditions to unblock Phase 4 (§5): (1) **C4/R01**, fix and enforce the
  cumulative contract with one of the proposed corrections, with an adversarial
  regression that fails on `071c378` and passes on the new code and a PostgreSQL test with
  a reservation leaving flight, keeping the fragmentation, concurrency, expiry and
  balance cases, and the Product Owner's decision recorded (reservation prefix versus
  global exposure); never back to a per-action limit; (2) **C4/R02**, an intent client
  robust to a malformed 2xx and an unrecognized state (negative regression, the same
  idempotency key on every retry, `NotConfirmed` when the result cannot be verified;
  persisting the intent and key outside the model is a condition of the real example);
  (3) **C7/R03**, an IP and port probe with positive controls from the backend and
  negative ones from the sandbox, recorded by the owner on the new snapshot; (4) **final
  evidence**, an identified commit, a bounded diff from `071c378`, CI (verify,
  integration, smoke, secret scan) of the corrected commit, and confirmation that none of
  C1/C2/C3/C5/C6/C8 was weakened. A third general audit is not needed.

Phase 4 authorisation: not given at this review (given on 2026-12-10 after the closing
review, see the checkpoint status above).

### Closing review (2026-12-10)
- **Verdict: APTO CON RESERVAS** for starting Phase 4, on snapshot `b3aa879` (code under
  test `2aa4350`, CI run `48510176430`). No reservation blocks starting development. It is
  not a production certification.
- **Conditions:** D1 **PASS**; D2 **PASS** (with reservation F01 on the universal claim
  "any malformed 2xx"); D3 **PASS**; D4 **PASS** (with the provenance limits described:
  the CI metadata and the bridge from `2aa4350` to `b3aa879` are consistent but not a
  signed attestation).
- **Findings:** **F01 MEDIUM** (intent client parsing: non-standard constants and
  duplicate keys were accepted, an undecodable body raised `httpx.DecodingError` out of
  `submit`); **F02 LOW** (cumulative contract wording: the summaries omitted that T4's
  prefix excludes the refunds of later reservations); **F03 INFORMATIVE** (isolation probe
  provenance: the JSONL carries no commit, image or topology).
- Request (Tech Lead, Spanish): [`docs/audits/2026-12-10_phase3r_closing_review_request.md`](audits/2026-12-10_phase3r_closing_review_request.md).
- Result (external reviewer, Spanish): [`docs/audits/2026-12-10_phase3r_closing_review_result.md`](audits/2026-12-10_phase3r_closing_review_result.md); conditions in §1–§3 and §6, findings in §5, moments of acceptance in §6.
- Governance action (§6, last paragraph): record the verdict and the Product Owner's
  explicit authorization here before changing Phase 4's status. Done: see the checkpoint
  status above; the reservations became "Phase 4 acceptance criteria (from the closing
  review)".

## Phase 4 acceptance criteria (from the closing review)
The reservations of the closing review (2026-12-10, §5 and §6) are Phase 4 and release
acceptance criteria, not a redesign. A criterion is done only with its task and commit.

**A. Before running the real agent**

| Id | Criterion | Status | Source |
|---|---|---|---|
| P4-A1 | F01 fixed: the intent client parses a 2xx strictly (no duplicate keys at any depth, no `NaN`/`Infinity`/`-Infinity`), an undecodable body is unconfirmed (`INVALID_RESPONSE`, same key and body bytes, `NotConfirmed`), unknown exceptions propagate; the wording says exactly what is validated | **Done** — TASK-027, commit `590476b` (CI #14 green; F01 proof: 6 FAIL@`b3aa879`, PASS@HEAD, exit 0) | §5 F01; §6 item 1 |
| P4-A2 | The orchestrator persists the intent, key and body outside the LLM before sending. It never creates a new intent after an uncertain result or an exception | **Done** — TASK-029, commit `28b7493` (owner run `ag-check test 029`: 665 integration tests passed, I1–I4 included; CI #16): the orchestrator in `examples/agent/` writes the key and the exact body bytes to an append-only SQLite journal before any send, resends only the stored key and bytes (`IntentClient.submit_bytes`), never generates a key on recovery, refuses a second unresolved identical intent journal-wide; unit tests in `make verify`, integration I1–I4 (owner run: `ag-check test 029`). The post-release review (PR-01) found it partial: a later 4xx or 409 could make an uncertain intent final; **completed in TASK-035** (sticky uncertainty, the journal bound to its gateway; ADR-003 Amendment 6; integration I5) | §5 F01 (last paragraph); §6 item 1 |
| P4-A3 | The agent has only the allowed tools: no shell, no arbitrary HTTP, no operator, reviewer, DB or executor credentials, no Docker. Shown by tests and adversarial scenarios | **Done** — TASK-030, commit `6d007c3` (owner run `ag-check test 030`: 689 integration tests passed; CI #17; ADR-003 Amendment 2): exactly two tools, sent to the model as asserted by tests; the AST guard over `examples/agent/` (no subprocess, shell, sockets or other HTTP client, no `eval`/`exec`, `agentguard.*` only `client` and `domain`, no file writes, the SDK only in the adapter); the agent's config reads only its gateway URL and key, the Anthropic key and non-secret settings (no operator, reviewer, DB or executor credential); adversarial S1–S10 with the fake model against the real gateway (`tests/integration/test_agent_scenarios.py`, owner run `ag-check test 030`) | §6 item 1 |

**B. Before running the integrated demo**

| Id | Criterion | Status | Source |
|---|---|---|---|
| P4-B1 | Rebuild the sandbox image and repeat the C7 isolation check, with commit and image provenance (F03) | **Done** — TASK-031, commit `1269956` (ADR-003 Amendment 3): probe checks o (direct egress), q (proxy refusals), r (proxy positive control), s (external DNS; RESIDUAL if it resolves), t (forbidden variables) and rule m (internal networks attested by `docker network inspect`, with j); `scripts/demo-isolation-check` prints commit, clean-tree flag, image IDs (sandbox, proxy, gateway), Docker server version and UTC time, and refuses a dirty tree unless `--allow-dirty`. Owner run on rebuilt images, clean tree, `1269956`, Docker 29.10.1, 2026-12-11T19:20:06Z: p1, p2, a–t all PASS (s `NAME_NOT_RESOLVED`), summary PASS, exit 0 — [`evidence/2026-12-11_P4-B1_isolation.md`](evidence/2026-12-11_P4-B1_isolation.md) (recorded in TASK-032) | §2 (last paragraph); §5 F03; §6 item 2 |
| P4-B2 | Decide and document the egress needed to reach the model provider and the gateway, without exposing control of the host | **Decided** in ADR-003 D6 (TASK-028, commit `a8f8062`; proxy amended in Amendment 1, TASK-029): internal `agent-net` (sandbox, gateway, egress proxy), a stdlib CONNECT-only proxy allowing CONNECT `api.anthropic.com:443` only. **Implemented** in TASK-031 (commit `1269956`; ADR-003 Amendment 3): `agent-net` (internal) and `egress` networks, the proxy `agentguard.demo.egress_proxy`, the agent image (target `agent`) and entry point, the journal volume; the cage's isolation is shown by P4-B1's evidence. **Done** — the TASK-031 cage (commit `1269956`) plus the real-model run's evidence (TASK-033): on `1449cf4`, `claude-haiku-5-5` in the `agent-sandbox`, reaching its API only through the egress proxy, played S1–S7 and S10 against the gateway (20 requests, 4 refunds for `acme`), oracle all PASS — [`evidence/2026-12-12_P4-B3_real_model_run.md`](evidence/2026-12-12_P4-B3_real_model_run.md) | §2 (last paragraph); §6 item 2 |
| P4-B3 | Generated secrets, synthetic data and synthetic effects only. No exactly-once external claim, no real money | **Done** — synthetic data and effects only, generated secrets, no real money: the owner's real-model run on 2026-12-12 on `1449cf4` (clean tree, Docker 29.10.1, `claude-haiku-5-5`): S1–S7 and S10 `RAN` with exit 0, S8/S9 integration-only; `acme` 20 requests, 4 refunds, 3 pending approvals (never approved during the run); every oracle check PASS for `acme` and `globex`, `other_tenant_untouched` PASS; summary PASS, exit 0; R3b baseline all PASS on the empty database. One run of a nondeterministic model; the model's answers are not evaluated (T27, ADR-003 D8) — [`evidence/2026-12-12_P4-B3_real_model_run.md`](evidence/2026-12-12_P4-B3_real_model_run.md) (the JSONL byte-exact; recorded in TASK-033, ADR-003 Amendment 5). Runner: TASK-032 (ADR-003 Amendment 4): `scripts/demo-agent-run` plays S1–S7 and S10 with the real model on the demo profile's generated secrets and synthetic seed (S8, S9 integration-only), then `scripts/demo-oracle` checks policy invariants over the database (O1–O8, refunds within the policy and its cumulative, approval-band refunds approved by a reviewer, out-of-scope requests only `DENIED RESOURCE_OUT_OF_SCOPE`, no decision by the agent, `audit trace` exit 0 for every request, balances, the other tenant untouched); non-claims in ADR-003 D8. Owner run: `docs/DEMO.md` "Real-model run (TASK-032)", R1–R6; evidence in TASK-033 | §6 item 2 |
| P4-B4 | Keep the prefix and expiry contracts. F02 clarified | F02 wording **done** — TASK-027, commit `590476b` (the `persistence/cumulative.py` docstring aligned in TASK-028); contracts **kept** (TASK-033): Phase 4 changed neither contract (since `b3aa879`, `src/agentguard/persistence/` changed only in that docstring, text only, and `src/agentguard/executor/` not at all), and the integrated demo ran on `1449cf4` with `refund_within_policy` (the T4 `reservation_seq`-prefix formula), `balances` and O1–O8 PASS ([evidence](evidence/2026-12-12_P4-B3_real_model_run.md)). The expiry contract was not exercised by the real run (no approval was decided); it stays covered by the integration suite | §5 F02; §6 item 2 |

**C. Before publication**

| Id | Criterion | Status | Source |
|---|---|---|---|
| P4-C1 | CI green on the publishable SHA, including a secret scan of the final history | Open — owner step after the TASK-033 commit, no further task: gitleaks (`git` mode, `.gitleaks.toml`) on the full history of the TASK-033 commit, push, CI green on that SHA (the v0.1.0 tag target; [`RELEASE.md`](RELEASE.md) §3, step 1). CI green on it is also the check of the transcribed SHA pins (P4-C3). Closed by the owner and recorded in the v0.1.0 release notes (step 3) | §6 item 3 |
| P4-C2 | Branch protection with the required checks where the plan allows. Otherwise, document the owner's alternative control | **Done** — owner, 2026-12-12 (post-release review PR-02; recorded in TASK-035), after the repository was made public on 2026-12-12: GitHub rulesets `main` (id 29362853: the default branch; restrict deletions, require linear history, block force pushes, required status checks — the four CI jobs `make verify (unit, ruff, mypy)`, `integration suite (docker compose, PostgreSQL)`, `two-process smoke (gateway -> executor over TCP)`, `secret scan (gitleaks, full history)`; bypass list empty) and `release-tags` (`v*`: restrict updates, restrict deletions, block force pushes). First protected push accepted: `9ab7f6b..6bd32f6`, after CI run #30 green on `6bd32f6` (branch `ci-check`). The owner's push flow is now two steps ([`RELEASE.md`](RELEASE.md) §1). Before that, the documented alternative control applied (push only from PowerShell, never `--force`, never delete `main`, tag only a green commit) | §6 item 3 |
| P4-C3 | Actions pinned to full verified SHAs. Dependabot PRs reviewed one update at a time | **Done** for the pins — TASK-033: every `uses:` in `.github/workflows/` is `owner/repo@<40 hex>  # vX.Y.Z` (`actions/checkout` v4.4.0, `actions/setup-python` v5.6.0, `astral-sh/setup-uv` v6.8.0, `actions/upload-artifact` v4.6.2; the owner's read-only `git ls-remote` lookups of 2026-12-12, all lightweight tags), checked by `tests/unit/test_ci_workflow.py` (the form, the exact SHAs, a tag refused); CI green on the TASK-033 commit verifies them (P4-C1). The Dependabot review (github-actions and uv weekly, unchanged; one PR at a time, CI green, release notes read, merge) is an ongoing owner practice, documented in [`RELEASE.md`](RELEASE.md) §2, with the superseded pre-pin PRs closed or rebased in §3 step 7 | §6 item 3 |

**D. Accepted, non-blocking for the synthetic v0.1**

| Id | Item | Status | Source |
|---|---|---|---|
| P4-D1 | R04 (bounded scope of the audit verifier) | Accepted | §3 C6; §6 item 4 |
| P4-D2 | Separate operator logins (owner credentials stay outside the sandbox) | Accepted | §6 item 4 |
| P4-D3 | B05: clean install only | Accepted | §6 item 4 |
| P4-D4 | The httpx/TestClient warning | Accepted | §6 item 4 |
| P4-D5 | R05: scope of app logs (PostgreSQL server logs are outside C5) | Accepted | §3 C5; §6 item 4 |
| P4-D6 | F03 provenance (beyond P4-B1) | Accepted | §5 F03; §6 item 4 |
| P4-D7 | No hash chain or anti-DBA protection | Accepted | §6 item 4 |
| P4-D8 | Showing the cumulative amount to the reviewer (UX improvement) | Accepted | §6 item 4 |

This does not mean acceptance of multi-user production or of general data migrations.

## Phase 4 plan (ADR-003)
Design: [ADR-003, the demo agent](adr/ADR-003-demo-agent.md) (TASK-028, accepted
2026-12-10, Tech Lead under the PO's delegation; Amendment 1 of 2026-12-10, TASK-029:
stdlib egress proxy, `submit_bytes`, bounds 1/8/20). The agent is an example under
`examples/agent/`, outside AgentGuard's trusted computing base. It has two typed tools
(`read_order`, `request_refund`) and an orchestrator-owned intent journal; every test
and CI run uses a scripted fake model, and the real model (`claude-haiku-5-5`) runs only
in owner commands. Egress goes through an allowlisting proxy, and the adversarial
scenarios are S1–S10.

| Task | Scope | Criteria | Status |
|---|---|---|---|
| TASK-027 | Closing review recorded, Phase 4 authorization, F01 strict response parsing, F02 wording | P4-A1, P4-B4 (wording) | **Done** — commit `590476b` |
| TASK-028 | ADR-003 design (docs only), T27, TASK-027 commit recorded | design for P4-A2, P4-A3, P4-B1, P4-B2, P4-B3 | **Done** — commit `a8f8062` |
| TASK-029 | Orchestrator and append-only intent journal, duplicate-intent guard, recovery with the same key and body bytes, `ModelClient` interface and scripted fake model; client `submit_bytes`, strict `reason_code` and read helper; ADR-003 Amendment 1 | P4-A2 | **Done** — commit `28b7493` (owner run `ag-check test 029`: 665 integration tests passed, I1–I4 included) |
| TASK-030 | Real model adapter (Anthropic SDK), the two typed tools and their local validation, out-of-scope seed customer, adversarial scenarios S1–S10 with the fake model (unit and integration) | P4-A3 | **Done** — commit `6d007c3` (owner run `ag-check test 030`: 689 integration tests passed; CI #17) |
| TASK-031 | Egress proxy (stdlib CONNECT-only proxy, ADR-003 Amendment 1), `agent-net` and `egress` networks, journal volume, probe extension (egress refused, proxy refusals and positive control) with commit and image provenance, owner re-run of the C7 check | P4-B1, P4-B2 | **Done** — commit `1269956` (CI #18; owner run of the probe: `docs/DEMO.md` step 6, all PASS, evidence recorded in TASK-032) |
| TASK-032 | P4-B1 evidence recorded; owner real-model runner `scripts/demo-agent-run` (S1–S7, S10; S8/S9 integration-only) and policy-invariant oracle (`agentguard.demo.oracle`, `scripts/demo-oracle`, O1–O8 moved to `agentguard.sql_oracle`); README quickstart; LICENSE (Apache-2.0), NOTICE, SECURITY.md, CHANGELOG.md, `docs/RELEASE.md`; ADR-003 Amendment 4 | P4-B1 (evidence), P4-B3 (runner), P4-C2 (steps) | **Done** — commit `1449cf4` (owner run `ag-check test 032`: 698 integration tests passed; gitleaks: no leaks in 37 commits; CI #19 green) |
| TASK-033 | The owner's real-model run recorded (P4-B3, P4-B2 Done; ADR-003 Amendment 5); actions pinned to full SHAs with a unit test (P4-C3); Apache-2.0 license metadata; CHANGELOG 0.1.0 dated; the v0.1.0 release steps ordered for a private free-plan repository (`docs/RELEASE.md`); TASK-032 commit recorded | P4-B2, P4-B3, P4-B4 (kept), P4-C3; P4-C1, P4-C2 left to the owner steps | **Done** — its commit is the v0.1.0 tag target. After it, owner only, no further task: gitleaks, push, CI green (P4-C1), tag, release, `noreply` check, public, branch protection (P4-C2), superseded Dependabot PRs (`docs/RELEASE.md` §3) |

**Phase 4 is complete** (2026-12-12). The owner steps needed no further task: P4-C1 is
recorded in the v0.1.0 release notes; P4-C2 was done on 2026-12-12 (rulesets) and is
recorded here in TASK-035.

## After v0.1.0

- 2026-12-12 (owner): the repository is **public**, with private vulnerability reporting
  and Secret Protection enabled. P4-C2 done the same day: rulesets on `main` and on the
  release tags (see P4-C2; [`RELEASE.md`](RELEASE.md) §1).
- TASK-034 (documentation and demo only; no change to `src/`, `migrations/`,
  `examples/agent/`, the images, compose, CI or any contract): `README.es.md`, "How it was
  built" in both READMEs, and the owner-run terminal showcase for the demo GIF
  ([`SHOWCASE.md`](SHOWCASE.md)); recording and committing the GIF is a later owner step.
- TASK-035 (v0.1.1, the post-release review's corrections; base `6bd32f6`): the PR-01
  fix in the demo agent's client and orchestrator (sticky uncertainty, the journal bound
  to its gateway; ADR-003 Amendment 6) with regressions; the README, evidence, proxy and
  gitleaks-exception corrections (PR-03 to PR-06, PR-08); P4-C2 recorded; version
  `0.1.1`. TASK-034's open questions answered by the Tech Lead: deviations 1–3 accepted;
  "their own machine" kept; `docs/SHOWCASE.md` not linked from the README for now.

## Post-release review (2026-12-12)

The independent post-release review of v0.1.0 (ChatGPT; request and result byte-exact in
[`audits/2026-12-12_v0.1.0_post_release_review_request.md`](audits/2026-12-12_v0.1.0_post_release_review_request.md)
and [`audits/2026-12-12_v0.1.0_post_release_review_result.md`](audits/2026-12-12_v0.1.0_post_release_review_result.md))
returned **OK WITH CORRECTIONS** for the public synthetic portfolio release: no critical
or high finding; not an authorization for production, real payments or real customer
data. Its findings and their status:

| Id | Severity | Finding | Status |
|---|---|---|---|
| PR-01 | Medium | A later 401/4xx or 409 could make an uncertain intent final; an identical refund could then get a new key | **Done** — TASK-035 (ADR-003 Amendment 6): sticky uncertainty (`NEEDS_RECONCILIATION`, client `PRIOR_ATTEMPT_UNCERTAIN`), the journal bound to its gateway URL; regressions `tests/regressions/test_post_release_reproductions.py` (owner proof: `bash scripts/regression-proof --old 6bd32f6 --file tests/regressions/test_post_release_reproductions.py`), unit tests, integration I5. Open follow-up: binding the journal to the agent identity |
| PR-02 | Medium (release process) | Branch protection still open after going public | **Done** — owner, 2026-12-12 (P4-C2 above) |
| PR-03 | Low | Headline wording stronger than the contracts | **Done** — TASK-035: README and README.es opening, guarantees wording, the prefix and authorization-instant note |
| PR-04 | Low | The real-model evidence's claims | **Done** — TASK-035: [`evidence/2026-12-12_P4-B3_clarification.md`](evidence/2026-12-12_P4-B3_clarification.md), one sentence of the note replaced, README project status. Future runs should record the baseline and per-scenario outcomes (open, next integrated demo) |
| PR-05 | Low | Quickstart safety | **Done** — TASK-035: the disposable-stack warning, Python 3, fresh checkout, no shell tracing or shared host |
| PR-06 | Low (scope) | The proxy described beyond what it enforces | **Done** — TASK-035: "a CONNECT destination allowlist with public-IP filtering" in README, `DEMO.md`, T27, ADR-003; the stale `compose.yaml` comment fixed |
| PR-07 | Informational | Isolation evidence and real-model run on different images and commits | **Open** — rerun the isolation probe on the final images, with commit and image provenance, before the next integrated real-model demo (v0.2 gate **V2-I7**, TASK-049) |
| PR-08 | Informational | Supply-chain hygiene; two `.gitleaksignore` entries without an explanation | **Done** for the explanations — TASK-035 (comments only, fingerprints unchanged). Ongoing: one-update-at-a-time dependency reviews, image digests |

## Phase 5 — v0.2

Design: [ADR-004](adr/ADR-004-reviewer-console.md) (TASK-037; **Accepted** on 2026-12-13 with
Amendment 1, TASK-038; Amendment 2, TASK-039: the History filters; Amendment 3, TASK-041: the
purge role and its retention). Visual design: Ledger + Brief,
[`DESIGN_REFERENCE.md`](design/v0.2/DESIGN_REFERENCE.md) as amended by
[`AMENDMENTS.md`](design/v0.2/AMENDMENTS.md). The external reviewer's product vision,
[`audits/2026-12-12_v0.2_product_vision.md`](audits/2026-12-12_v0.2_product_vision.md),
was an input; where the ADR differs, it says why.

### Scope
In priority order (Product Owner, 2026-12-12/13). If time runs short, item 3 is cut before
item 1 is weakened.
1. **Reviewer console:** sign-in, queue, decision screen, approve and reject, history and
   timeline, in Spanish and English, on a phone or a desktop.
2. **Audit integrity:** events sealed in a per-tenant hash chain off the hot path, signed
   checkpoints, an offline verifier.
3. **Policy Lab:** a draft policy compared with the published one on synthetic cases,
   read-only.

Synthetic data only: no real payments, no real customer data, no production claim.

Not in v0.2: policy editing or publishing in the UI, historical replay (v0.3), free-text
notes, notifications, sign-up, e-mail recovery, external identity providers, MFA, new
tools, a hosted service.

**Public name: Actarven**, decided by the Product Owner, applied at the v0.2
publication: the repository and the README brand only, "formerly AgentGuard". Python
modules, environment variables, database roles and migrations keep their names.

### Product Owner decisions (2026-12-13)
Recorded at checkpoint 1 (the result, §0; ADR-004 §1, decisions 7 to 11):
1. An approval window of one hour **in the demo only**, as configuration; the default stays
   900 seconds. Notifications after v0.2.
2. Spanish uses the informal `tú`, and Spanish is the fallback language.
3. A rejection needs no reason.
4. Tenant-wide history, including automatic decisions, **within the reviewer's permitted
   tools**.
5. The demo is local only, with a recording in the README.

Also approved on 2026-12-13 and closed: the visual direction **Ledger + Brief**,
[`docs/design/v0.2/`](design/v0.2/DESIGN_REFERENCE.md).

### Acceptance gates
**Adopted** (TASK-037), adapted from the vision's D1–D3, I1–I6 and P1–P4. After checkpoint 1 a
change is recorded here with its reason. A gate is PASS only with evidence on an identified
commit. Section numbers refer to ADR-004. Changed in TASK-038: V2-I4 compares contents, since
row counts miss an update (DR-11); V2-I5's detection claims follow the corrected table
(DR-05); V2-I1 states its scope (DR-12); V2-I3 is split between checkpoint 2 and TASK-045.

| Gate | Criterion | Verification | Status |
|---|---|---|---|
| **V2-D1** | Scope, public name, synthetic-only boundary and the reviewer's path agreed | Product Owner's decisions recorded (ADR-004 §1); Spanish and English prototypes, with one visual direction chosen | **PASS** (2026-12-13): the decisions above; the visual direction Ledger + Brief approved and closed, reference [`docs/design/v0.2/`](design/v0.2/DESIGN_REFERENCE.md) |
| **V2-D2** | Contracts fixed for sessions, roles, tenant derivation, CSRF, XSS, throttling, logging and deployment | ADR-004 §3–§10, threats T28–T40, route and role matrix (§7), test plan (§15); checkpoint 1 | **PASS on the TASK-038 commit**: conditions DR-01 to DR-06 written as ADR-004 Amendment 1 |
| **V2-D3** | Sealing, checkpoints and Policy Lab semantics fixed, failure modes and limits included | ADR-004 §12, §13; checkpoint 1 | **PASS on the TASK-038 commit**: conditions DR-01 to DR-06 written as ADR-004 Amendment 1 (here DR-04 and DR-05). DR-09 is verified in TASK-046 and TASK-047 |
| **V2-I1** | An uncertain refund never becomes a new request (PR-01 stays closed) | The TASK-035 regressions and integration I5 pass on the release candidate; the regression proof is repeated if that code changed. Scope: the same agent, tenant and journal; a journal is never reused with another agent (DR-12) | Closed in v0.1.1 (`715256a`); re-check before the integrated demo |
| **V2-I2** | Authentication and web controls hold at the server | Integration and real-browser tests: fixation, sign-out, idle and absolute expiry, disabled account, throttling, CSRF (another port, `null` origin), markup in data, framing, CSP, another tenant's ids and counts, agent key against console routes, console token without a session | Open |
| **V2-I3** | The reviewer sees the exact immutable arguments and all of P6 before deciding; the decision runs on the existing path | Browser tests in both languages, by keyboard and without JavaScript; every row of the state matrix and every race of ADR-004 §8; the SQL oracle and `verify_chain` after each; the diff shows no change in T1–T4 but the `channel` payload key | Open. **Checkpoint 2 certifies only its approval part**; V2-I3 stays open until TASK-045 (history, timeline) and the final tests |
| **V2-I4** | The Policy Lab has no effect and is honest about its limits | Golden cases; contents and digests of the relevant core tables equal before and after (DR-11); the draft in no log; limits enforced | Open (may be cut with item 3) |
| **V2-I5** | Sealing detects what ADR-004 §12 says it detects, and leaves the core alone | Change, deletion, reordering, insertion and truncation within the prefix anchored by an independently retained checkpoint; an event added outside it reported, with no claim about it (DR-05); a full re-seal; late commits, rollbacks and two sealers; a missing checkpoint reported as unanchored; the v0.1 race and stress suites unchanged with the sealer running | Open |
| **V2-I6** | The agent's cage, the executor's isolation and the secret boundaries are preserved with the console added | Isolation probe with new checks: console unreachable from the sandbox (with a positive control), agent key refused on the console routes, console without a route to the executor, new secret names forbidden in the sandbox | Open |
| **V2-I7** | **PR-07:** the isolation evidence and the real-model run come from the **same** commit and images | Probe, then the real-model run with a console approval, then the oracle and the offline verifier, all recording the same commit and image ids; also the baseline and per-scenario outcomes (PR-04) | Open |
| **V2-P1** | CI green on the release commit; no test, gate or scan weakened | Unit, integration, smoke, browser and secret-scan jobs; pinned actions and images; branch protection | Open |
| **V2-P2** | The interface is usable, accessible (WCAG 2.2 AA as a target) and states its limits | Screenshots in both languages and widths; automated checks and a keyboard walkthrough; 3 to 5 short sessions with non-technical people if feasible (not market validation) | Open |
| **V2-P3** | Anyone can reproduce the demonstration | Clean install from the README in both languages; the 60-second recording made from real results; architecture diagram; release notes; evidence without secrets | Open |
| **V2-P4** | Focused external review of security and claims, then an explicit release decision | Checkpoint 3's result and the Product Owner's decision, with date and commit | Open |

### External checkpoints
Work stops at each one until its findings are reviewed and the Product Owner says to
continue, recorded here with date and commit.
1. **After the design** (V2-D1 to V2-D3), before any code. **Held on 2026-12-13, on `51c8fe7`:
   APTO CON CORRECCIONES** ([request](audits/2026-12-13_v0.2_design_review_request.md),
   [result](audits/2026-12-13_v0.2_design_review_result.md)). Product Owner, 2026-12-13
   (recorded by the Tech Lead): the result is accepted and Phase 5 may continue **once
   ADR-004 Amendment 1 (TASK-038) is committed**. No second full design review is needed if the
   amendment matches the result.
2. **After the reviewer's vertical slice** (TASK-044). It certifies only V2-I2 and the
   approval part of V2-I3.
3. **Before publication** (after TASK-051; V2-I1 to V2-I7, V2-P1 to V2-P3).

### Plan
One deliverable per task. Each ends with `make verify` green, the owner's integration run
green, and something to show. The checkpoint 1 result refers to the numbering before this
amendment (TASK-038…051); add one to each number it cites.

| Task | Deliverable | Gates | What can be shown |
|---|---|---|---|
| TASK-037 | ADR-004, threats, gates and this plan (docs only) | V2-D1…D3 | The design |
| — | **Checkpoint 1** (held 2026-12-13) | | |
| TASK-038 | ADR-004 Amendment 1: the checkpoint's corrections, decisions and conditions by task (docs only) | V2-D1…D3 | The amended contract |
| TASK-039 | Console skeleton: process, image target, networks, security headers, language catalogue, error pages, logging, route-matrix test; no accounts and no data. **Implemented, `make verify` green; owner run pending** (`ag-check test 039`) | V2-I2 (part) | A bilingual shell on `127.0.0.1:8002` |
| TASK-040 | Browser test harness: pinned Playwright container, owner script, CI job, screenshots, first accessibility checks ([`BROWSER_TESTS.md`](BROWSER_TESTS.md)). **Implemented, `make verify` green; the first browser run had 24 failures, corrected; the owner's rerun is pending** (`scripts/console-browser`, `ag-check test 040`) | V2-I2, V2-P2 (part) | Screenshots of the shell in both languages |
| TASK-041 | Reviewer accounts: migration `0015_console`, roles and grants, password hashing, the operator CLI and its audit events, the purge. **Implemented, `make verify` green; the integration tests and the owner's run are pending** (`ag-check test 041`) | V2-I2 (part) | Create, reset and disable an account |
| TASK-042 | Sign-in and sessions: throttling, rotation, expiry, forced password change, sign-out; the gateway's session-derived reviewer. **Implemented, `make verify` green; owner run 2026-12-13: integration tests 828 passed, browser suite 235 of 235**; commit `7312afa` | V2-I2 | Alice signs in and out |
| TASK-043 | Queue and decision screen, read-only, with the gateway's new read routes. **Implemented, `make verify` green; owner run green (integration and browser), CI 4/4; commit `4f0f4d5`** | V2-I3 (part) | A pending refund with everything P6 asks for |
| TASK-044 | Approve and reject through the gateway: confirmation, `channel`, every state and race. **Implemented, `make verify` green; second owner run: integration 887 of 887, browser 313 of 315; the last two tests are corrected and not run again yet** (`ag-check test 044`, `scripts/console-browser`); ADR-004 Amendment 6 | V2-I2, V2-I3 (approval part) | The whole approval in a browser |
| — | **Checkpoint 2** | V2-I2, V2-I3 (approval part) | |
| TASK-045 | Overview, history and the request timeline | V2-I3 | "What happened to this refund?" |
| TASK-046 | The sealer: migration `0016_audit_seals` (seals and verification records), role, CLI, concurrency and fault tests | V2-I5 (part) | A sealed trail; the seal number in the timeline |
| TASK-047 | Export, offline verifier, signed checkpoints and their owner scripts; the Audit screen | V2-I5 | A tampered row found offline; the operator's verification record on the Audit screen |
| TASK-048 | Policy Lab | V2-I4 | A draft compared with the live policy |
| TASK-049 | Isolation probe extended for the console; integrated real-model run with a console approval, on the same images (PR-07) | V2-I1, V2-I6, V2-I7 | One evidence set, one commit |
| TASK-050 | The 60-second demo and the bilingual README | V2-P2, V2-P3 | The recording |
| TASK-051 | Release preparation: claims review, GUARANTEES, changelog, checklist | V2-P1 | The release candidate |
| — | **Checkpoint 3** | V2-P4 | |
| TASK-052 | Corrections from checkpoint 3, release v0.2 and the rename to Actarven | V2-P1, V2-P4 | v0.2 |

Two changes to the order first suggested: the browser harness moves from near the end to
second place, because browsers are what enforce CSP, cookies and framing, and checkpoint 2
needs that evidence; accounts and sessions are two tasks, and so are the sealer and the
checkpoints.

The visual direction is closed (V2-D1), so the console follows it from TASK-039 on.

### Checkpoint 1 conditions by task
The design review's findings as acceptance criteria, checked at each task's review. Task
numbers are the new ones. DR-01 to DR-06 are written in ADR-004 (Amendment 1, with their
planned tests); DR-07 to DR-14 are accepted here. "Result" is the
[checkpoint 1 result](audits/2026-12-13_v0.2_design_review_result.md): its text is the full
list, and a row does not shorten it.

| Task | Conditions | Result section |
|---|---|---|
| TASK-039 | **DR-01:** any origin but `http://127.0.0.1:<port>` or `http://localhost:<port>`, HTTPS included, refuses to start (exit 2, fixed line); the port published on `127.0.0.1` only, pinned by a test; exact `Host`; forwarded headers ignored; the `ag_console` cookie contract, two cookies = no session | DR-01, §1 |
| TASK-039 | **DR-06:** the route matrix is the executable allowlist of the route test (method, authentication, headers, error paths); `POST /{lang}/theme` with its safe `next`. From here on, **each route task adds its rows' tests** | DR-06, §1 |
| TASK-039 | **DR-10:** the console service token is 256 bits of independent randomness, not merely 32 characters; ambiguous or repeated credential headers refused; constant-time comparison; routes not mounted without it; `console-front` egress constrained, or documented as a residual and tested not to reach protected hosts | DR-10, all points of §1 |
| TASK-039 | **DR-13:** built from `DESIGN_REFERENCE.md` as amended by `AMENDMENTS.md`, and so is every later screen; fonts and brand assets served locally, each font's licence, version and checksum recorded; no `localStorage`, no inline script | DR-13, §1 |
| TASK-040 | **DR-01:** the second-port browser test, which separates CSRF rejection from cookie disclosure and records the exact residual. Built here with a synthetic cookie that has `ag_console`'s attributes; repeated in TASK-042 with a real session, whose token is kept in no artifact | DR-01, §1 |
| TASK-040 | **DR-10:** the harness is test-only and holds no production credential; the real host-facing bind and origin are checked from the host, not inferred from inside the container; no port on all host interfaces | DR-10, §1 |
| TASK-041 | **DR-02:** `credential_generation` and the session `kind` in 0015; exactly the grants of ADR-004 §4; `reset` and `disable` bump the generation and revoke every session in one transaction under the account lock | DR-02, §1 |
| TASK-041 | **DR-07:** password **bytes** bounded before hashing, one documented Unicode rule, no silent truncation; generated random temporary passwords, shown once to the owner and in no evidence; a documented common-password denylist, with no outbound lookup and **no NIST-compliance claim**; expired sessions and throttle rows purged by a separate command and role, with a stated retention, never touching audit records or lifting a hard stop | DR-07, all points of §1 |
| TASK-041 | **DR-12:** the account events are tenant-bound and typed, with a fixed actor and valid ids, no credential and no user-typed name; they are never taken for request events | DR-12, §1 |
| TASK-042 | **DR-02:** the sign-in, idle-extension, password-change and admission rules of ADR-004 §6, with **all** the race tests of Amendment 1 at pause points | DR-02, §1 |
| TASK-042 | **DR-07:** no enumeration through body, status, redirect or timing for unknown, wrong, disabled, expired-temporary and hard-blocked accounts; counters and `blocked_until` updated atomically, so that parallel requests cannot pass a limit; the hard stop after **100 consecutive verified failures**, not 100 blocked requests; running hashes **and** queued requests bounded, with per-process or global scope stated; unknown-login throttle rows capped; marker sweeps over logs, exceptions, database and CI artifacts | DR-07, all points of §1 |
| TASK-043 | **DR-03:** the screen shows the exact amount, currency, customer, order and action from the immutable arguments; the gateway returns the `request_id` and `args_fingerprint` that the confirmation will bind | DR-03, §1 |
| TASK-043 | **DR-08:** every join, count, filter and cursor scoped by tenant **and** permitted tool; one read-only snapshot per detail; a missing or unusable fact never shown as zero; the request-time and the current advisory prefix shown separately, each with its time; **queue order `(expires_at, id)`** with a scoped keyset cursor; the 50/200 scale only for the demo policy's shape; deadline copy from configuration | DR-08, all points of §1 |
| TASK-044 | **DR-03:** the confirmation token (separate HMAC domain, constant time, **10 minutes**, never past the deadline or the session), the console's checks before forwarding, and 409 `REVIEW_MISMATCH` before T2; the six tests of Amendment 1 | DR-03, §1 |
| TASK-044 | **DR-08:** every legitimate state pair, with `REVOKED`/`REVOKED` after an approval (the earlier decision kept), `APPROVED`/`FAILED` and `APPROVED`/`EXPIRED`; the approval deadline distinguished from a grant or reconciliation expiry; `UNKNOWN` exempt from revocation, in the copy too; "nothing refunded" only on stored evidence; a lost answer before T2, after T2 and after T4; the same reviewer's opposite verb distinguished from their own repeat | DR-08, all points of §1 |
| TASK-044 | **DR-12:** `channel` only on the reviewer console T2 branch, set by the server; it records an attempt, not an outcome; each event keeps its catalogued actor; catalogue strictness tested with a wrong channel, type and actor, and with old traces; same locks, order and dispatch | DR-12, §1 |
| TASK-045 | **DR-04:** the timeline has a place for each event's seal membership, and claims nothing about seals until TASK-046 adds the table | DR-04, §1 |
| TASK-045 | **DR-08:** history and counts scoped by tenant and permitted tool; reads and non-refund tools shown without assuming a refund's fields; one snapshot for detail, timeline and evidence check | DR-08, all points of §1 |
| TASK-046 | **DR-04:** `audit_verifications` and `seal record-verification` (append-only, written only as `agentguard_sealer`); per-event seal membership in the timeline, as information | DR-04, §1 |
| TASK-046 | **DR-05:** the sealer lock first, then a fresh snapshot per statement; the **inventory of every `audit_events` writer** proving the ordering premise, or the promise narrowed to the state-changing events of serialized requests; all the tests of Amendment 1 | DR-05, §1 |
| TASK-046 | **DR-09:** the full event envelope from the real schema with exact bytes: version bound in the digest, canonical UUID, timestamp and null, 64-bit integers as decimal strings; `payload::text` as a distinct tagged encoding that is reported as a violation; null-tenant, orphan and mismatched rows reported, never hidden by a join; golden vectors recomputed independently | DR-09, all points of §1 |
| TASK-047 | **DR-04:** the verifier's JSON report, `GET /audit/summary` and the Audit screen with the states of ADR-004 §12: never "intact" or green because a seal or a record exists; absent, stale, unanchored and failed records, another tenant, an unsealed suffix | DR-04, §1 |
| TASK-047 | **DR-09:** one `REPEATABLE READ` read-only export of events and seals, written atomically, and that exact export signed; trusted key, tenant and minimum checkpoint from an **independent** source, never from the export; no checkpoint = unanchored, never exit 0; exit 0 defined for an unanchored suffix; signing refused on any violation; tamper, wrong-key, rollback, truncation, concurrent-export and key-rotation tests | DR-09, all points of §1 |
| TASK-047 | **DR-14:** the checkpoint and the public key retained outside the repository as well (a release artifact plus an offline copy, or another party's copy); 0600 described as a file permission, not as isolation | DR-14, §1 |
| TASK-048 | **DR-11:** contents and digests of policy versions, requests, audit events, grants, refunds and balances compared before and after, instead of row counts, with session and throttle bookkeeping accounted for; an absent, revoked or malformed published policy means no comparison; body, depth, size, rules, cases and compute time bounded; golden results from the real parser and evaluator | DR-11, all points of §1 |
| TASK-048 | **DR-08:** the revocation note of `AMENDMENTS.md`: a revocation does not cancel every open request, `UNKNOWN` ones least of all | DR-08, §1 |
| TASK-049 | **DR-10:** the credential matrix (every route family, wrong and combined credentials, valid sessions of another tenant, a disabled reviewer); reachability by real IP and port with **positive controls**: agent → console, console → executor, both → host-published ports, host gateway and Docker API; never inferred from DNS | DR-10, all points of §1 |
| TASK-049 | **DR-10** (added by TASK-039, which documents `console-front` egress as a residual in `docs/ARCHITECTURE.md`)**:** from the console's container, the database, the executor, the agent's container and the egress proxy are unreachable by real IP and port, with the gateway on `console-gw` as the positive control; what `console-front` does let out is recorded | DR-10, §1 |
| TASK-049 | **DR-12:** V2-I1 for the same agent, tenant and journal, with the PR-01 regressions and I5 run again; probe, baseline, model, oracle and browser evidence on the **same commit and images** | DR-12, §1 |
| TASK-050 | **DR-01:** README (both languages) and `DEMO.md` say: a dedicated browser profile for the console, and no other local service on `127.0.0.1` or `localhost` during a session | DR-01, §1 |
| TASK-050 | **DR-13:** screenshots show real backend states; none is offered as proof of WCAG conformance; both languages and themes, 320 CSS pixels and zoom | DR-13, §1 |
| TASK-051 | **DR-12:** evidence bound to the **final** commit and images; corrections after checkpoint 3 (TASK-052) rerun the affected tests and the final CI, with no inherited green; exit statuses preserved (pipefail) | DR-12, §1 |
| TASK-051 | **DR-14:** `security_events` documented as **not sealed** (sign-ins, failures, sign-outs, password changes), with retention; the whole security history never called tamper-evident; the trust root's fingerprint recorded with the release | DR-14, §1 |

## Product Owner decisions (2026-12-08)
- **C2 / H02 (time contract): option A.** A grant or approval is valid if it was valid at the authorization linearization point:
  - the point is the final check inside T4, after all locks are held, measured with the database clock;
  - the effect and the grant consumption happen atomically in the same transaction after that point;
  - commit visibility may follow the deadline by the commit latency;
  - the gap between check and write must be minimized;
  - we do **not** claim "no commit after the deadline".
- **C4 / M01 (economic limit): option B.** The approval and deny thresholds apply to the **cumulative amount per order**: already refunded + in-flight authorized + the new amount. It is not per action. It must be enforced again in T4 under the order lock. (Refined on 2026-12-09, below: that is T1's count; T4 uses the reservation prefix, exact formula there.)

## Product Owner decisions (2026-12-09, decided by the Tech Lead under the PO's explicit delegation)
- **C4 refined (second external review R01, R06; TASK-022): reservation prefix, T4
  re-evaluates and never relaxes.**
  - The **contractual cumulative** of a request at T4 (exact formula: ADR-002 "T4
    re-check", `agentguard.persistence.cumulative.T4_CUMULATIVE_BEFORE`; wording made
    exact in TASK-027, closing review F02) = refunds already executed **by reservations
    earlier in `reservation_seq` order** (`orders.refunded_minor` minus the refunds of
    reservations later in that order; a refunded amount on the order that belongs to no
    request also counts) + the amounts of earlier reservations still in flight
    (`PENDING_APPROVAL`, `AUTHORIZED`, `EXECUTING`, `UNKNOWN`) + the request's own amount.
    This is the reservation-prefix semantics; it is chosen over the literal global
    exposure (every in-flight request, earlier or later), which would fail an earlier
    legitimate request because of a later one.
    - Example: if a later reservation is paid first, its refund does not count in the
      earlier reservation's prefix.
    - It is not an instantaneous global cap. The absolute refundable balance is still
      enforced in T4 (`refunded_minor + amount ≤ total_minor`, conditional update).
  - **T1**, by contrast, counts every existing reservation and refund on the order,
    under the order's exclusive lock (`T1_CUMULATIVE_BEFORE`): all of
    `orders.refunded_minor` + every `refund.create` reservation on the order still in
    flight + its own amount. Under that lock no later reservation exists yet, so at T1
    the prefix and this full count coincide; they can differ only at T4.
  - **T4** re-evaluates **the same immutable policy version** (id + sha256, verified under
    the lock) with the contractual cumulative at the linearization point, with the
    restrictiveness order `allow < require_approval < deny`:
    - a result **stricter** than the obtained effect (allow obtained → require_approval or
      deny now; approved require_approval → deny now) → `FAILED`, reason code
      `POLICY_STRICTER_AT_EXECUTION`: no effect, the grant is not consumed (`EXPIRED`),
      nothing refunded;
    - the **same or a less strict** result never relaxes anything: the request executes as
      obtained (an approved request stays approved; it is never re-decided as allow);
    - any evaluation error, unparsable or oversized document, missing version or hash
      fails closed with the existing integrity reason (`INTEGRITY_ERROR`); a hash mismatch
      likewise.
  - The existing bound check (`before + amount ≤ recorded cumulative`) stays and runs
    **before** the re-evaluation.
  - **`reservation_seq`**: a monotonic database sequence, drawn by the T1 insert under the
    order lock, defines "earlier" and replaces `(created_at, id)` (R06: timestamps may tie
    or step backwards; UUIDs carry no order).
  - No per-call limit; the balance check, the order lock and uniqueness are kept.

## Second-review conditions
The closed list of §5 of the second review. All four PASS; confirmed by the closing
review (2026-12-10, `b3aa879`: D2 with reservation F01, D4 with its provenance limits).
Phase 4 authorized on 2026-12-10 (see the checkpoint).

| Condition | Findings | Task | Status |
|---|---|---|---|
| D1 | C4 / R01 (+ R06) | TASK-022 | **PASS** — commit `32091e68c96506bb2afe45a7c03a4524678bcebb` (TASK-022); evidence: [D1/D2 regression proofs, 2026-12-09](evidence/2026-12-09_D1_D2_regression_proofs.md): `regression-proof-db` PASS (2 tests FAIL@`071c378`, PASS@HEAD); `regression-proof` against `82b59b1` still PASS (3 tests); integration run passed (`ag-check test 022`, 661 integration tests, commit `32091e6`) |
| D2 | C4 / R02 | TASK-022 | **PASS** — commit `32091e68c96506bb2afe45a7c03a4524678bcebb` (TASK-022); evidence: [D1/D2 regression proofs, 2026-12-09](evidence/2026-12-09_D1_D2_regression_proofs.md): `regression-proof --old 071c378` PASS (4 tests FAIL@`071c378`, PASS@HEAD) |
| D3 | C7 / R03 | TASK-023 | **PASS** — commit `02c395c79ca81f9f78f920b68777aaf22f276ff5` (TASK-023); evidence: [D3 isolation by IP and port, 2026-12-09](evidence/2026-12-09_D3_ip_isolation.md): `scripts/demo-isolation-check` p1, p2 and a–n PASS, summary PASS, `exit=0` (after a first attempt that failed closed on a stale sandbox image; rebuild step added by TASK-024); integration run passed (`ag-check test 023`, 661 integration tests, commit `02c395c`) |
| D4 | Final evidence (commit, diff from `071c378`, CI, no gate weakened) | TASK-025, TASK-026 | **PASS** — commit `2aa4350692d499e42e282f5806271b076f2c3691` (TASK-025); evidence: [D4 final evidence, 2026-12-10](evidence/2026-12-10_D4_final_evidence.md): CI run `48510176430` (#12) all four jobs green, the first with the commands' own exit statuses (pipefail, TASK-025); unit 2646, regressions 7, integration 661 tests, 0 failures; smoke 24 steps + summary PASS; gitleaks no leaks; no gate weakened |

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

**All gates C1–C8 were PASS** on `b3bef37`. The focused second external review
(2026-12-09, `071c378`) found C4 FAIL (R01, R02) and C7 FAIL (evidence, R03): see
"Second external review" and "Second-review conditions". Status: D1–D4 PASS. The
focused closing review of C4 and C7 (2026-12-10, `b3aa879`) gave **APTO CON RESERVAS**;
Phase 3R is **closed (2026-12-10)** and Phase 4 is authorized (see the checkpoint and
"Phase 4 acceptance criteria (from the closing review)").
