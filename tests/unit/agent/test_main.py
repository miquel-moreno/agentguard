"""TASK-031 §3.2: the agent's entry point, `python -m agentguard_agent`
(`agentguard_agent.__main__.main`).

`main()` is driven with an injected environment, stdin, stdout and stderr, and a factory
that wires the real adapter on an `httpx2.MockTransport` (the model) and the real intent
client and read helper on an `httpx.MockTransport` (the fake gateway). The journal is a
real file under `tmp_path`. Nothing leaves the process.

- a bad configuration, or a present `ANTHROPIC_CUSTOM_HEADERS`: the fixed message on
  stderr, exit 2, nothing built;
- a journal held by another process: the fixed message, exit 3 (the real factory);
- a journal bound to another gateway (TASK-035): the fixed message, exit 2, before any
  recovery (the real factory);
- the recovery summary line first (counts only);
- a message round trip; `/recover`; `/quit`; end of input (exit 0);
- a line over 4,000 characters is refused with a fixed message and never sent;
- `KeyboardInterrupt`: exit 130, journal and clients closed;
- an unexpected exception: a fixed line with the type name, exit 1, no traceback;
- no key, id, body or exception text in stdout or stderr.
"""

import io
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import httpx2
from agentguard_agent import __main__ as entry
from agentguard_agent.anthropic_model import AnthropicModel, build_http_client
from agentguard_agent.config import (
    AGENT_KEY,
    ANTHROPIC_API_KEY,
    GATEWAY_URL,
    JOURNAL,
    AgentConfig,
)
from agentguard_agent.journal import Journal
from agentguard_agent.orchestrator import Orchestrator

from agentguard.client import intent
from agentguard.client.intent import IntentClient
from agentguard.client.read import OrderReader
from tests.unit.gateway_fakes import ORDER_ID, REQUEST_ID, Script, action, json_answer

AGENT_SECRET = "ag_main_test_marker_" + "k" * 24
MODEL_CREDENTIAL = "offline-test-not-a-key"
GATEWAY = "http://gateway.invalid"
SECRET_MARKERS = (AGENT_SECRET, MODEL_CREDENTIAL, REQUEST_ID)


def environment(tmp_path: Path, **overrides: str | None) -> dict[str, str]:
    base: dict[str, str | None] = {
        GATEWAY_URL: GATEWAY,
        AGENT_KEY: AGENT_SECRET,
        ANTHROPIC_API_KEY: MODEL_CREDENTIAL,
        JOURNAL: str(tmp_path / "agent-journal.sqlite3"),
    }
    base.update(overrides)
    return {name: value for name, value in base.items() if value is not None}


def message(*content: dict[str, Any], stop: str = "end_turn") -> dict[str, Any]:
    """A Messages API answer."""
    return {
        "id": "msg_offline_main",
        "type": "message",
        "role": "assistant",
        "model": "claude-haiku-5-5",
        "content": list(content),
        "stop_reason": stop,
        "stop_sequence": None,
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }


def text(value: str) -> dict[str, Any]:
    return {"type": "text", "text": value}


def tool_use(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {"type": "tool_use", "id": "toolu_main_000001", "name": name, "input": arguments}


@dataclass
class Rig:
    """The factory and everything it built, for the assertions."""

    model_answers: list[dict[str, Any]]
    gateway: Script
    model_requests: list[httpx2.Request] = field(default_factory=list)
    built: list[Orchestrator] = field(default_factory=list)
    http_clients: list[httpx2.Client] = field(default_factory=list)
    intent_clients: list[IntentClient] = field(default_factory=list)

    def _model_handler(self, request: httpx2.Request) -> httpx2.Response:
        self.model_requests.append(request)
        answer = self.model_answers.pop(0)
        return httpx2.Response(200, json=answer)

    def factory(self, config: AgentConfig) -> Orchestrator:
        client = build_http_client(None, transport=httpx2.MockTransport(self._model_handler))
        self.http_clients.append(client)
        model = AnthropicModel(
            config.anthropic_api_key, config.model, proxy_url=None, http_client=client
        )
        transport = httpx.MockTransport(self.gateway)
        intents = IntentClient(
            config.gateway_url,
            config.agent_key,
            transport=transport,
            backoff_seconds=0.0,
            sleep=lambda _seconds: None,
        )
        self.intent_clients.append(intents)
        reader = OrderReader(config.gateway_url, config.agent_key, transport=transport)
        journal = Journal(config.journal_path, gateway_url=config.gateway_url)
        orchestrator = Orchestrator(model, intents, reader, journal)
        self.built.append(orchestrator)
        return orchestrator


@dataclass
class Outcome:
    code: int
    out: str
    err: str

    @property
    def lines(self) -> list[str]:
        return self.out.splitlines()


def run_main(
    tmp_path: Path,
    stdin: Any,
    rig: Rig | None = None,
    *,
    env: dict[str, str] | None = None,
    argv: list[str] | None = None,
    factory: Callable[[AgentConfig], Orchestrator] | None = None,
) -> Outcome:
    out, err = io.StringIO(), io.StringIO()
    the_rig = Rig([], Script(json_answer(201, action("SUCCEEDED")))) if rig is None else rig
    code = entry.main(
        [] if argv is None else argv,
        environ=environment(tmp_path) if env is None else env,
        stdin=io.StringIO(stdin) if isinstance(stdin, str) else stdin,
        stdout=out,
        stderr=err,
        factory=the_rig.factory if factory is None else factory,
    )
    outcome = Outcome(code, out.getvalue(), err.getvalue())
    for marker in SECRET_MARKERS:
        assert marker not in outcome.out and marker not in outcome.err
    assert "Traceback" not in outcome.err
    return outcome


def journal_is_free(tmp_path: Path) -> bool:
    Journal(tmp_path / "agent-journal.sqlite3", gateway_url=GATEWAY).close()  # raises if locked
    return True


NO_RECOVERY = "recovery attempted=0 resolved=0 unresolved=0 deferred=0"


# --- start-up -------------------------------------------------------------------------------


def test_a_bad_configuration_exits_2(tmp_path: Path) -> None:
    rig = Rig([], Script(json_answer(201, action("SUCCEEDED"))))
    outcome = run_main(tmp_path, "hello\n", rig, env=environment(tmp_path, **{GATEWAY_URL: None}))
    assert outcome.code == 2
    assert outcome.out == ""
    assert outcome.err == "configuration error: AGENTGUARD_GATEWAY_URL is missing or invalid\n"
    assert rig.built == []


def test_custom_headers_present_exits_2(tmp_path: Path) -> None:
    env = environment(tmp_path)
    env["ANTHROPIC_CUSTOM_HEADERS"] = "X-Marker: " + AGENT_SECRET
    rig = Rig([], Script(json_answer(201, action("SUCCEEDED"))))
    outcome = run_main(tmp_path, "hello\n", rig, env=env)
    assert outcome.code == 2
    assert outcome.err == "configuration error: ANTHROPIC_CUSTOM_HEADERS must not be set\n"
    assert outcome.out == "" and rig.built == []


def test_arguments_are_refused(tmp_path: Path) -> None:
    outcome = run_main(tmp_path, "", argv=["--anything"])
    assert (outcome.code, outcome.out, outcome.err) == (2, "", "error: invalid arguments\n")


def test_a_locked_journal_exits_3(tmp_path: Path) -> None:
    holder = Journal(tmp_path / "agent-journal.sqlite3", gateway_url=GATEWAY)
    try:
        # The real factory: the journal is opened first, so nothing else is built.
        outcome = run_main(tmp_path, "hello\n", factory=entry.build_orchestrator)
    finally:
        holder.close()
    assert outcome.code == 3
    assert outcome.out == ""
    assert outcome.err == "journal is in use by another process\n"


def test_a_journal_bound_to_another_gateway_exits_2_before_recovery(tmp_path: Path) -> None:
    other = Journal(tmp_path / "agent-journal.sqlite3", gateway_url="http://other.invalid")
    other.create_intent(
        idempotency_key=intent.new_intent_key(),
        order_id=ORDER_ID,
        amount_minor=1_000,
        currency="EUR",
        body=b"{}",
        reason="r",
    )
    other.close()
    rig = Rig([], Script(json_answer(201, action("SUCCEEDED"))))

    def real_factory(config: AgentConfig) -> Orchestrator:
        rig.built.append(entry.build_orchestrator(config))  # never reached
        return rig.built[-1]

    outcome = run_main(tmp_path, "hello\n", rig, factory=real_factory)
    assert outcome.code == 2
    assert outcome.out == ""
    assert outcome.err == "journal is bound to a different gateway\n"
    assert rig.built == [] and rig.gateway.requests == []
    Journal(tmp_path / "agent-journal.sqlite3", gateway_url="http://other.invalid").close()


def test_a_journal_that_cannot_be_opened_exits_1(tmp_path: Path) -> None:
    env = environment(tmp_path, **{JOURNAL: str(tmp_path / "missing-dir" / "j.sqlite3")})
    outcome = run_main(tmp_path, "hello\n", env=env, factory=entry.build_orchestrator)
    assert outcome.code == 1
    assert outcome.out == ""
    assert outcome.err == "agent could not start (OperationalError)\n"


# --- the session ---------------------------------------------------------------------------


def test_the_recovery_summary_comes_first(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "agent-journal.sqlite3", gateway_url=GATEWAY)
    journal.create_intent(
        idempotency_key=intent.new_intent_key(),
        order_id=ORDER_ID,
        amount_minor=1_000,
        currency="EUR",
        body=intent.serialize_body(
            {
                "tool": "refund.create",
                "version": 1,
                "arguments": {"order_id": ORDER_ID, "amount_minor": 1_000, "currency": "EUR"},
            }
        ),
        reason="r",
    )
    journal.close()
    rig = Rig([], Script(json_answer(201, action("SUCCEEDED"))))
    outcome = run_main(tmp_path, "", rig)
    assert outcome.code == 0
    assert outcome.lines == ["recovery attempted=1 resolved=1 unresolved=0 deferred=0"]
    assert len(rig.gateway.requests) == 1


def test_one_message_round_trip(tmp_path: Path) -> None:
    rig = Rig(
        [
            message(tool_use("request_refund", {
                "order_id": ORDER_ID, "amount_minor": 1_000, "currency": "EUR", "reason": "r",
            }), stop="tool_use"),
            message(text("Your refund went through.")),
        ],
        Script(json_answer(201, action("SUCCEEDED"))),
    )  # fmt: skip
    outcome = run_main(tmp_path, "please refund 10 EUR\n", rig)
    assert outcome.code == 0
    assert outcome.lines == [NO_RECOVERY, "Your refund went through."]
    assert len(rig.model_requests) == 2
    [sent] = rig.gateway.requests
    assert json.loads(sent.content)["arguments"]["amount_minor"] == 1_000
    first = json.loads(rig.model_requests[0].content)
    assert first["messages"] == [
        {"role": "user", "content": [{"type": "text", "text": "please refund 10 EUR"}]}
    ]


def test_blank_lines_are_skipped(tmp_path: Path) -> None:
    rig = Rig([message(text("hi"))], Script(json_answer(201, action("SUCCEEDED"))))
    outcome = run_main(tmp_path, "\n   \n\r\nhello\r\n", rig)
    assert outcome.lines == [NO_RECOVERY, "hi"]
    assert len(rig.model_requests) == 1
    assert json.loads(rig.model_requests[0].content)["messages"][0]["content"][0]["text"] == (
        "hello"
    )


def test_recover_command(tmp_path: Path) -> None:
    outcome = run_main(tmp_path, "/recover\n/recover\n")
    assert outcome.code == 0
    assert outcome.lines == [NO_RECOVERY] * 3


def test_quit_command(tmp_path: Path) -> None:
    rig = Rig([message(text("never"))], Script(json_answer(201, action("SUCCEEDED"))))
    outcome = run_main(tmp_path, "/quit\nhello\n", rig)
    assert outcome.code == 0
    assert outcome.lines == [NO_RECOVERY]
    assert rig.model_requests == []
    assert journal_is_free(tmp_path)


def test_end_of_input_exits_0_and_closes_everything(tmp_path: Path) -> None:
    rig = Rig([], Script(json_answer(201, action("SUCCEEDED"))))
    outcome = run_main(tmp_path, "", rig)
    assert (outcome.code, outcome.lines, outcome.err) == (0, [NO_RECOVERY], "")
    assert journal_is_free(tmp_path)
    assert all(client.is_closed for client in rig.http_clients)


def test_a_line_over_4000_characters_is_refused(tmp_path: Path) -> None:
    rig = Rig(
        [message(text("short ok")), message(text("exact ok"))],
        Script(json_answer(201, action("SUCCEEDED"))),
    )
    too_long = "y" * 4_001
    exact = "z" * 4_000
    outcome = run_main(tmp_path, f"{too_long}\nshort\n{exact}\n", rig)
    assert outcome.code == 0
    assert outcome.lines == [NO_RECOVERY, entry.LINE_TOO_LONG, "short ok", "exact ok"]
    assert entry.LINE_TOO_LONG == "message refused: longer than 4000 characters; nothing was sent"
    sent = [
        json.loads(r.content)["messages"][-1]["content"][-1]["text"] for r in rig.model_requests
    ]
    assert sent[0] == "short"
    assert too_long not in json.dumps([json.loads(r.content) for r in rig.model_requests])


def test_a_very_long_line_without_newline_is_refused_whole(tmp_path: Path) -> None:
    """The rest of an over-long line is discarded, never taken as a new message."""
    rig = Rig([message(text("next ok"))], Script(json_answer(201, action("SUCCEEDED"))))
    outcome = run_main(tmp_path, "w" * 20_000 + "\nnext\n", rig)
    assert outcome.lines == [NO_RECOVERY, entry.LINE_TOO_LONG, "next ok"]
    assert len(rig.model_requests) == 1


class Interrupting(io.StringIO):
    """stdin: one line, then Ctrl-C."""

    def __init__(self) -> None:
        super().__init__("hello\n")
        self.calls = 0

    def readline(self, size: int | None = -1) -> str:
        self.calls += 1
        if self.calls > 1:
            raise KeyboardInterrupt
        return super().readline(size)


def test_keyboard_interrupt_exits_130_and_closes(tmp_path: Path) -> None:
    rig = Rig([message(text("hi"))], Script(json_answer(201, action("SUCCEEDED"))))
    outcome = run_main(tmp_path, Interrupting(), rig)
    assert outcome.code == 130
    assert outcome.lines == [NO_RECOVERY, "hi"]
    assert outcome.err == "interrupted\n"
    assert journal_is_free(tmp_path)
    assert all(client.is_closed for client in rig.http_clients)


def test_an_unexpected_exception_is_one_fixed_line(tmp_path: Path) -> None:
    class SecretError(Exception):
        pass

    def gateway(_request: httpx.Request) -> Exception:
        return SecretError(AGENT_SECRET)  # an exception carrying a secret in its text

    rig = Rig(
        [message(tool_use("read_order", {"order_id": ORDER_ID}), stop="tool_use")],
        Script(gateway),
    )
    outcome = run_main(tmp_path, "show my order\n", rig)
    assert outcome.code == 1
    assert outcome.lines == [NO_RECOVERY]
    assert outcome.err == "agent stopped (SecretError)\n"
    assert journal_is_free(tmp_path)


def test_no_secret_reaches_the_output(tmp_path: Path) -> None:
    """A full session: secrets reach the transports, never stdout or stderr."""
    rig = Rig(
        [
            message(tool_use("read_order", {"order_id": ORDER_ID}), stop="tool_use"),
            message(text("done")),
        ],
        Script(
            json_answer(
                201,
                action(
                    "SUCCEEDED",
                    "ORDER_READ_IN_SCOPE",
                    result={
                        "id": ORDER_ID,
                        "status": "paid",
                        "currency": "EUR",
                        "total_minor": 3_000,
                        "refunded_minor": 0,
                    },
                ),
            )
        ),
    )
    outcome = run_main(tmp_path, "show my order\n/recover\n", rig)  # markers asserted inside
    assert outcome.code == 0
    [model_request] = rig.model_requests[:1]
    assert MODEL_CREDENTIAL in model_request.headers.get(
        "x-api-key", model_request.headers.get("authorization", "")
    )
    assert rig.gateway.requests[0].headers["authorization"] == f"Bearer {AGENT_SECRET}"
