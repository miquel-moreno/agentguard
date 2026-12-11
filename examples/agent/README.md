# Demo agent

A customer-support agent for the synthetic shop. It reads orders and asks for refunds
through AgentGuard, with an agent key like any other client. The design is
[ADR-003](../../docs/adr/ADR-003-demo-agent.md), with its Amendments 1 and 2.

**It is an example, not part of AgentGuard's trusted computing base.** AgentGuard's
guarantees hold even if this agent is malicious or fully prompt-injected. Policy,
approvals, scope and the executor's re-checks bound what the agent can do; nothing here
does. The orchestrator is written carefully because it is the reference for
acceptance criteria P4-A2 and P4-A3, but no AgentGuard guarantee depends on it.

## What is here (TASK-029, TASK-030)

The package `agentguard_agent/`:

| Module | What it does |
|---|---|
| `model.py` | The `ModelClient` protocol and the turn types (frozen dataclasses, no SDK types): `ToolCall(call_id, name, arguments)`, `ToolResult(call_id, content)`, `ModelUnavailableError`. |
| `fake_model.py` | `ScriptedModel`, which replays a fixed script of turns. Every test and CI run uses it: no API key, no network. |
| `anthropic_model.py` | `AnthropicModel`, the real adapter: the official `anthropic` SDK and the Messages API. The only module that imports the SDK or its HTTP library (`httpx2`). |
| `prompts.py` | The fixed system prompt the real adapter sends. |
| `config.py` | `AgentConfig.from_env` (six variables, strict) and `build_orchestrator`. |
| `tools.py` | The two tools, `read_order` and `request_refund`, and their strict local validation. |
| `messages.py` | Every fixed sentence the model can be shown. |
| `journal.py` | The append-only SQLite intent journal (`intents`, `intent_events`). |
| `orchestrator.py` | The loop, the duplicate-intent guard, sending and `recover()`. |
| `scenarios.py` | The adversarial scenarios S1–S10 as data (ADR-003 D7). |

How the orchestrator handles refunds:
- It owns every intent. It writes the idempotency key and the exact body bytes to the
  journal **before** any send.
- It sends and resends only those stored bytes, with the stored key
  (`agentguard.client.intent.IntentClient.submit_bytes`). It never makes a new key for
  an intent it already has.
- The model's free-text `reason` stays in the journal. It is never sent to the gateway
  and never logged.
- The model sees only fixed sentences, validated states and reason codes, and the five
  order fields. It never sees keys, ids, bodies or raw responses. Tool results are paired
  with the model's calls by `call_id`.
- If the model provider fails, the answer is `the assistant is unavailable right now`
  and nothing runs.

All gateway access goes through `agentguard.client`. There is no shell, no other HTTP
client and no socket; an AST guard (`tests/unit/agent/test_agent_ast_guard.py`) enforces
it.

## The real model

The SDK (`anthropic==2.20.0`) is in the uv dependency group `agent`, which `dev`
includes: `uv sync --frozen` installs it for `make verify` and CI; the gateway and
executor runtime image (`--no-dev`) never does. Each request carries the model
(`claude-haiku-5-5` by default), `max_tokens` 1024, the fixed system prompt, exactly the
two tools with `strict: true`, `tool_choice` auto with parallel tool use disabled, and
thinking disabled. The HTTP client is built explicitly: no environment proxy, no
redirects, the egress proxy if configured.

Configuration (environment, read only by `AgentConfig.from_env`):

| Variable | Required | Default |
|---|---|---|
| `AGENTGUARD_GATEWAY_URL` | yes | |
| `AGENTGUARD_AGENT_KEY` | yes | |
| `ANTHROPIC_API_KEY` | yes (`<ANTHROPIC_API_KEY>`, provided by the owner) | |
| `AGENTGUARD_AGENT_MODEL` | no | `claude-haiku-5-5` |
| `AGENTGUARD_EGRESS_PROXY_URL` | no (`http://host:port`) | none |
| `AGENTGUARD_AGENT_JOURNAL` | no | `/var/lib/agent/agent-journal.sqlite3` |

A missing or invalid value fails with a message that names the variable, never its value.

## Not yet here

- The entry point, the container, its network and the egress proxy: TASK-031.
- The owner demo with the real model: TASK-032.

## Tests

- Unit: `tests/unit/agent/` (run by `make verify`), the adapter included, offline over
  `httpx2.MockTransport`: no key, no network.
- Integration (owner-run, PostgreSQL): `tests/integration/test_agent_orchestrator.py`
  (I1–I4) and `tests/integration/test_agent_scenarios.py` (S1–S10 with the fake model
  against the real gateway and executor).

pytest finds the package through `pythonpath = ["examples/agent"]` in `pyproject.toml`;
`make verify` also runs `mypy --strict examples/agent`.
