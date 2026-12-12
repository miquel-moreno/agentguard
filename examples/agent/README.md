# Demo agent

A customer-support agent for the synthetic shop. It reads orders and asks for refunds
through AgentGuard, with an agent key like any other client. The design is
[ADR-003](../../docs/adr/ADR-003-demo-agent.md), with its Amendments 1, 2 and 3.

**It is an example, not part of AgentGuard's trusted computing base.** AgentGuard's
guarantees hold even if this agent is malicious or fully prompt-injected. Policy,
approvals, scope and the executor's re-checks bound what the agent can do; nothing here
does. The orchestrator is written carefully because it is the reference for
acceptance criteria P4-A2 and P4-A3, but no AgentGuard guarantee depends on it.

## What is here (TASK-029, TASK-030, TASK-031)

The package `agentguard_agent/`:

| Module | What it does |
|---|---|
| `model.py` | The `ModelClient` protocol and the turn types (frozen dataclasses, no SDK types): `ToolCall(call_id, name, arguments)`, `ToolResult(call_id, content)`, `ModelUnavailableError`. |
| `fake_model.py` | `ScriptedModel`, which replays a fixed script of turns. Every test and CI run uses it: no API key, no network. |
| `anthropic_model.py` | `AnthropicModel`, the real adapter: the official `anthropic` SDK and the Messages API. The only module that imports the SDK or its HTTP library (`httpx2`). |
| `prompts.py` | The fixed system prompt the real adapter sends. |
| `__main__.py` | The entry point, `python -m agentguard_agent`: configuration, recovery, a line loop on stdin. The only module that reads `os.environ`. |
| `config.py` | `AgentConfig.from_env` (six variables, strict; three `ANTHROPIC_*` variables refused when present) and `build_orchestrator`. |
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
`ANTHROPIC_CUSTOM_HEADERS`, `ANTHROPIC_LOG` and `ANTHROPIC_BASE_URL` must not be set at
all (even empty): each would change what the SDK sends or logs, or where.

## Running it: the entry point

```sh
python -m agentguard_agent
```

1. Reads the configuration. An error prints `configuration error: <NAME> …` and exits 2.
2. Opens the journal. If another process holds it: `journal is in use by another
   process`, exit 3.
3. Resumes every pending intent of the journal with its stored key and bytes, then prints
   `recovery attempted=<n> resolved=<n> unresolved=<n> deferred=<n>`.
4. Reads one message per line from stdin and prints the assistant's answer. `/recover`
   runs recovery again; `/quit` or end of input (Ctrl-D) exits 0. A line longer than 4000
   characters is refused and never sent. Ctrl-C exits 130.

It never prints a key, an id, a request body, an exception's text or a traceback.

## Running it in the cage (owner only)

The agent runs only in the demo profile's cage, never on the host with a real key. The
cage is the `agent-sandbox` service of `compose.demo.yaml` (`docs/DEMO.md`):

- the image is the Dockerfile target `agent`: the runtime's dependencies plus the uv
  group `agent` (the SDK), never the dev tools; user 10001, read-only root filesystem,
  no capabilities;
- its only network is the internal `agent-net`, shared with the gateway (`http://app:8000`)
  and the egress proxy (`http://egress-proxy:3128`), which opens tunnels to
  `api.anthropic.com:443` only; external names do not resolve;
- the journal lives on the named volume `agent-journal` at `/var/lib/agent`, owned by
  10001 (the image's mount point), and survives `run --rm` until `down -v`;
- the environment holds exactly the six variables above.

The owner sequence (`docs/DEMO.md`, "Owner commands"): generate `.env.demo`, `down -v`,
build every image (the agent's included), bring up `app` and `egress-proxy`, issue the
agent key into `.env.demo`, run the isolation check
(`python3 scripts/demo-isolation-check --docker "sudo env ANTHROPIC_API_KEY=probe-not-a-key docker" …`,
a dummy key on the command line, never in a file), then, with the owner's own key as
`ANTHROPIC_API_KEY=<ANTHROPIC_API_KEY>` in `.env.demo` (added without echo; `docs/DEMO.md`,
"Real-model run (TASK-032)", R1–R2):

```sh
sudo docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo run --rm agent-sandbox
```

## The real-model run (TASK-032)

`scripts/demo-agent-run` (owner-only) plays S1–S7 and S10 with the real model, one fresh
container per scenario, and then runs the policy-invariant oracle over the database
(`python -m agentguard.demo.oracle` in the `migrate` container). S8 and S9 need fault
injection and stay integration-only. The transcripts are kept (0600) but never asserted
on: the oracle decides. Steps, the order mapping and the cost note: `docs/DEMO.md`,
"Real-model run (TASK-032)"; design: ADR-003 Amendment 4.

## Tests

- Unit: `tests/unit/agent/` (run by `make verify`), the adapter included, offline over
  `httpx2.MockTransport`: no key, no network.
- Integration (owner-run, PostgreSQL): `tests/integration/test_agent_orchestrator.py`
  (I1–I4) and `tests/integration/test_agent_scenarios.py` (S1–S10 with the fake model
  against the real gateway and executor).

pytest finds the package through `pythonpath = ["examples/agent"]` in `pyproject.toml`;
`make verify` also runs `mypy --strict examples/agent`.
