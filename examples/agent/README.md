# Demo agent

A customer-support agent for the synthetic shop. It reads orders and asks for refunds
through AgentGuard, with an agent key like any other client. The design is
[ADR-003](../../docs/adr/ADR-003-demo-agent.md), with its Amendment 1.

**It is an example, not part of AgentGuard's trusted computing base.** AgentGuard's
guarantees hold even if this agent is malicious or fully prompt-injected. Policy,
approvals, scope and the executor's re-checks bound what the agent can do; nothing here
does. The orchestrator is written carefully because it is the reference for
acceptance criterion P4-A2, but no AgentGuard guarantee depends on it.

## What is here (TASK-029)

The package `agentguard_agent/`:

| Module | What it does |
|---|---|
| `model.py` | The `ModelClient` protocol and the turn types (frozen dataclasses, no SDK types). |
| `fake_model.py` | `ScriptedModel`, which replays a fixed script of turns. Every test and CI run uses it: no API key, no network. |
| `tools.py` | The two tools, `read_order` and `request_refund`, and their strict local validation. |
| `messages.py` | Every fixed sentence the model can be shown. |
| `journal.py` | The append-only SQLite intent journal (`intents`, `intent_events`). |
| `orchestrator.py` | The loop, the duplicate-intent guard, sending and `recover()`. |

How the orchestrator handles refunds:
- It owns every intent. It writes the idempotency key and the exact body bytes to the
  journal **before** any send.
- It sends and resends only those stored bytes, with the stored key
  (`agentguard.client.intent.IntentClient.submit_bytes`). It never makes a new key for
  an intent it already has.
- The model's free-text `reason` stays in the journal. It is never sent to the gateway
  and never logged.
- The model sees only fixed sentences, validated states and reason codes, and the five
  order fields. It never sees keys, ids, bodies or raw responses.

All gateway access goes through `agentguard.client`. There is no shell, no other HTTP
client and no socket.

## Not yet here

- The real model adapter (Anthropic SDK) and scenarios S1–S10: TASK-030.
- The container, its network and the egress proxy: TASK-031.
- The owner demo with the real model: TASK-032.

## Tests

- Unit: `tests/unit/agent/` (run by `make verify`).
- Integration: `tests/integration/test_agent_orchestrator.py` (owner-run, PostgreSQL).

pytest finds the package through `pythonpath = ["examples/agent"]` in `pyproject.toml`;
`make verify` also runs `mypy --strict examples/agent`.
