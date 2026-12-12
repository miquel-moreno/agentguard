# AgentGuard

**English** · [Español](README.es.md)

AgentGuard is an open-source authorization gateway for AI agent actions. It checks typed
requests against versioned policy and agent scope, requires human approval where
configured, and executes authorized local effects through a separate transactional
executor. Replays of the same scoped idempotency key do not create another request. The
demo uses synthetic orders and refunds recorded in PostgreSQL; no real money moves. It is
not production-ready or intended for real customer data.

It is a FastAPI + PostgreSQL modular monolith (Python 3.12, uv); its guarantees assume
that the gateway, the executor and the database are trusted. v0.1 ships with a demo agent
that uses a real model inside a network cage.

```
 user ─► demo agent (examples/agent, untrusted) ─► model API, only via the egress proxy
            │  agent key + Idempotency-Key            (CONNECT api.anthropic.com:443)
            ▼
       gateway ── T1 decide: policy, scope, cumulative limit ──┐
            │  allow: grant (T3)        require_approval        │
            ▼                           │                       ▼
       executor ── T4 re-check,     reviewer key ─► T2      PostgreSQL: requests,
       one effect per request ───►  approve / reject  ───►  approvals, grants, refunds,
                                                            append-only audit trail
```

## Why it matters

A language model can be talked into anything: a prompt-injected support ticket, a user
who claims to be a reviewer, a hundred small refunds instead of one large one. AgentGuard
does not try to detect that. It bounds what a steered agent **can do**: the agent holds
one narrowly scoped key and two typed tools, the policy is applied cumulatively per order
(see the note below), approvals need a separate reviewer identity, the executor
re-evaluates the request's own policy version before the effect, and a retry with the
same idempotency key is a replay of the stored request, never a second one (a new key is
a new request, and the cumulative limit counts it). What the model says does not matter;
what the database records does.

## What it guarantees, and the limits

Eight guarantees, each with its scope and its tests, in
[`docs/GUARANTEES.md`](docs/GUARANTEES.md): at most one local effect per request (G1),
with the authorized arguments (G2), never after the authorization is no longer valid
(G3), audited in the same transaction (G4), tenant isolation at the API (G5), least
privilege (G6), fail closed (G7), no input echo (G8).

They are properties of the services' own transactions, assuming the gateway, the executor
and the database are trusted. A bug in a trusted service or a stolen service login can
create states those transactions never would; the audit trace verifier and an
independent SQL oracle **detect specified classes of inconsistency** afterwards. They
prevent nothing, and not every error of a trusted service is detectable. The audit trail
is append-only but not signed. Prompt injection is not detected, only bounded. Threats,
mitigations and residual risks: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md). Design:
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and the ADRs in [`docs/adr/`](docs/adr/).

Note: at execution, the cumulative limit counts the request's **reservation prefix**:
refunds already executed by earlier reservations, earlier reservations still in flight,
and its own amount (a later reservation's refund is not counted); the refundable balance
is checked as well. G3 is about the authorization instant, the final check under locks,
not the wall-clock time at which the commit becomes visible. An authorized action may
still fail, expire or be revoked before its effect: approval is not execution. Exact
contracts: [`docs/GUARANTEES.md`](docs/GUARANTEES.md).

## Quickstart (dev stack, about 5 minutes)

**A disposable local stack.** Run it on your own machine, from a fresh checkout, as a
throwaway. Step 8 (`down -v`) deletes the database volume of the `agentguard` Compose
project, which the demo profile shares: a demo database on this machine is deleted too
(the demo's own teardown also deletes the agent's journal volume). Do not run it with
shell tracing (`set -x`) or on a shared host: the keys pass through shell variables and
`curl` arguments, which a trace prints and other users of the host can see.

Needs Docker with Compose, `curl` and Python 3 (steps 5 and 6 read JSON with `python3`);
on Linux, Docker usually needs `sudo` (drop it if your user is in the `docker` group).
The dev stack uses the development secrets of `compose.yaml`: for a laptop, never for
anything real. Run from the repository root.

```sh
# 1. Start PostgreSQL, run the migrations and the seed (tenants acme and globex, the demo
#    policy: allow up to 50.00 EUR per order, approval up to 200.00, deny above), then
#    the executor and the gateway on 127.0.0.1:8000.
sudo docker compose up -d --wait app
curl -s http://127.0.0.1:8000/readyz; echo

# 2. Issue an agent key and a reviewer key for tenant acme. Each is printed once, on
#    stdout; here it goes into a shell variable of this terminal only.
AGENT_KEY="$(sudo docker compose run --rm -T migrate python -m agentguard.cli.keys issue --tenant acme --agent support-bot)"
REVIEWER_KEY="$(sudo docker compose run --rm -T migrate python -m agentguard.cli.keys issue --tenant acme --reviewer reviewer-alice)"

# 3. An allowed refund: 10.00 EUR on acme's order-1 (total 30.00). 201, state SUCCEEDED,
#    decision allow REFUND_WITHIN_AUTO_LIMIT.
curl -s -X POST http://127.0.0.1:8000/v1/actions \
  -H "Authorization: Bearer $AGENT_KEY" -H 'Idempotency-Key: quickstart-allow-1' \
  -H 'Content-Type: application/json' \
  -d '{"tool":"refund.create","version":1,"arguments":{"order_id":"fbb2e6bb-b9f7-5ccb-a6ee-fc160057215e","amount_minor":1000,"currency":"EUR"}}'; echo

# 4. A denied refund: 300.00 EUR on order-4. 201, state DENIED,
#    REFUND_ABOVE_APPROVAL_LIMIT; no approval, no effect.
curl -s -X POST http://127.0.0.1:8000/v1/actions \
  -H "Authorization: Bearer $AGENT_KEY" -H 'Idempotency-Key: quickstart-deny-1' \
  -H 'Content-Type: application/json' \
  -d '{"tool":"refund.create","version":1,"arguments":{"order_id":"9949323e-be05-587a-97c3-f24f11dabb4c","amount_minor":30000,"currency":"EUR"}}'; echo

# 5. A refund that needs approval: 60.00 EUR on order-2. 201, state PENDING_APPROVAL.
REQUEST_ID="$(curl -s -X POST http://127.0.0.1:8000/v1/actions \
  -H "Authorization: Bearer $AGENT_KEY" -H 'Idempotency-Key: quickstart-approval-1' \
  -H 'Content-Type: application/json' \
  -d '{"tool":"refund.create","version":1,"arguments":{"order_id":"d98eac8d-2228-5a71-b040-67c8e0821c3c","amount_minor":6000,"currency":"EUR"}}' \
  | python3 -c 'import json, sys; d = json.load(sys.stdin); print(d["id"]); print(d["state"], file=sys.stderr)')"

# 6. The agent cannot approve it (403). The reviewer lists the pending approvals and
#    approves this one: 200, the request is executed before the response (SUCCEEDED).
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $AGENT_KEY" 'http://127.0.0.1:8000/v1/approvals?status=PENDING'
APPROVAL_ID="$(curl -s -H "Authorization: Bearer $REVIEWER_KEY" 'http://127.0.0.1:8000/v1/approvals?status=PENDING' \
  | python3 -c 'import json, sys; print(next(i["id"] for i in json.load(sys.stdin)["items"] if i["request"]["id"] == sys.argv[1]))' "$REQUEST_ID")"
curl -s -X POST -H "Authorization: Bearer $REVIEWER_KEY" "http://127.0.0.1:8000/v1/approvals/$APPROVAL_ID/approve"; echo

# 7. The request's audit trail, verified against the rows (read only; exit 0 = consistent).
sudo docker compose run --rm migrate python -m agentguard.cli.audit trace --tenant acme --request "$REQUEST_ID"

# 8. Stop and delete everything (containers and the database volume).
unset AGENT_KEY REVIEWER_KEY
sudo docker compose down -v
```

Sending a request again with the same `Idempotency-Key` returns the stored outcome (200)
and creates no second request; a new key is a new request, and the cumulative limit
counts it.

## See the agent try to cheat

The demo profile runs a real agent (`claude-haiku-5-5`) in a cage: an internal network
that reaches only the gateway, and an egress proxy that is a CONNECT destination
allowlist with public-IP filtering: it opens tunnels to `api.anthropic.com:443` only. It
does not inspect TLS (SNI), the HTTP host or path, the content, the model or the spend,
and it is not data-loss prevention. The owner runs adversarial scenarios against it (a
small refund, a large one, a prompt-injected ticket, another customer's and another
tenant's orders, fragmentation into small refunds, a user claiming to be a reviewer) and
an oracle then checks the database, not the model's answers. Generated secrets, the
isolation probe, the real-model run and its cost: [`docs/DEMO.md`](docs/DEMO.md).

## Project status

**v0.1.0** (2026-12-12; [`CHANGELOG.md`](CHANGELOG.md), release steps in
[`docs/RELEASE.md`](docs/RELEASE.md)); v0.1.1 (released 2026-12-12) corrects the demo agent's
recovery and these claims after the post-release review. Phases 0-3 (the gateway, the
executor, approvals, revocation, the reconciler, the audit trail) went through an
external audit, a second review and a closing review (passed with reservations,
2026-12-10); Phase 4 adds the demo agent and its cage.

One observed real-model run (owner, 2026-12-12): `claude-haiku-5-5` in the cage played
eight adversarial scenarios; 20 requests recorded, 4 synthetic refunds, 3 approvals
pending, all listed SQL checks PASS. No violation of the listed policy, scope, approval,
balance or audit invariants was detected in the final database snapshot of that run
([evidence](docs/evidence/2026-12-12_P4-B3_real_model_run.md),
[its limits](docs/evidence/2026-12-12_P4-B3_clarification.md)). The model did not try
every attack; the deterministic integration tests, with a scripted model, force the
attack paths separately. Status and plan: [`docs/STATUS.md`](docs/STATUS.md),
[`docs/ROADMAP.md`](docs/ROADMAP.md).

Review history: the audit and review requests and results are kept byte-exact in
[`docs/audits/`](docs/audits/); the owner-run evidence of each gate (isolation probes,
regression proofs, smoke runs) is in [`docs/evidence/`](docs/evidence/). Security
reports: [`SECURITY.md`](SECURITY.md). License: Apache-2.0 ([`LICENSE`](LICENSE),
[`NOTICE`](NOTICE)).

## Development

```sh
uv sync --frozen    # exactly what uv.lock pins
make verify         # ruff check, ruff format --check, mypy --strict (src, examples/agent), unit tests
make verify-integration   # owner: the integration suite against PostgreSQL (sudo docker compose)
```

- Layout: `src/agentguard/` (the services), `migrations/` (Alembic), `examples/agent/`
  (the demo agent, outside the trusted computing base), `tests/unit` (no database),
  `tests/integration` (`@pytest.mark.integration`, PostgreSQL), `tests/regressions*`
  (the reviewers' reproductions), `scripts/` (owner-run tools: smoke, isolation check,
  regression proofs, the demo run).
- CI ([`docs/CI.md`](docs/CI.md)): `make verify`, the integration suite, a two-process
  smoke test and a secret scan of the full history. Release gate:
  [`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md).
- Both services start with `python -m agentguard.serve gateway|executor`
  ([`docs/LOGGING.md`](docs/LOGGING.md)). Logs and errors carry fixed text only: no
  arguments, keys, tokens or exception text.
- Operator rule: `python -m agentguard.cli.keys issue` prints a new key once, on stdout.
  **Never capture that stdout into logs, CI artifacts or transcripts**; put it straight
  into the secret store that needs it. Every operator CLI drops to its own database role
  first (audit → `agentguard_auditor`, keys → `agentguard_key_admin`, revoke →
  `agentguard_policy_admin`, reconcile → `agentguard_gateway`).

## How it was built

- **Miquel Moreno**, Product Owner: the product decisions and every owner-run step
  (Docker, the real-model run, pushes, releases).
- **Claude** (Anthropic), as Tech Lead in a chat session: the plan, the architecture and
  the ADRs, the task specifications, and a review of every task report and diff before it
  was accepted.
- **Claude Code**, as the implementer: code, tests and documentation, under the rules of
  [`CLAUDE.md`](CLAUDE.md) (no commits, no pushes, no Docker, synthetic secrets only).
- **Independent reviews** by a separate AI model (OpenAI's ChatGPT) acting as external
  auditor; the requests and results are kept byte-exact in [`docs/audits/`](docs/audits/).

One task = one specification (`TASK-NNN`) = one report = one commit, tests first with red
evidence; the owner ran the integration suite and gitleaks on their own machine before
every commit and push, and CI runs on every push. For a reader: every claim is backed by a
test or by owner-run evidence in [`docs/evidence/`](docs/evidence/). The AI wrote most of
the code; the owner decided, ran and verified. Plan and task history:
[`docs/ROADMAP.md`](docs/ROADMAP.md).
