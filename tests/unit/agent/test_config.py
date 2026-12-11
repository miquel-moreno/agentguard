"""TASK-030 §3.3: the agent's configuration and its factory (`agentguard_agent.config`).

- `AgentConfig.from_env(environ)` reads exactly six variables, strictly (since
  TASK-031 they are exactly the sandbox's `SANDBOX_ENV_NAMES`), and checks three more
  only for absence (TASK-031, decision 2: `ANTHROPIC_CUSTOM_HEADERS`, `ANTHROPIC_LOG`,
  `ANTHROPIC_BASE_URL`; present, even empty → `ConfigError`). The gateway
  URL and the agent key keep the names the demo sandbox already used; `ANTHROPIC_API_KEY`;
  `AGENTGUARD_AGENT_MODEL` (default `claude-haiku-5-5`); `AGENTGUARD_EGRESS_PROXY_URL`
  (optional, `http://host:port` only); `AGENTGUARD_AGENT_JOURNAL` (default
  `/var/lib/agent/agent-journal.sqlite3`).
- A missing or invalid value raises `ConfigError` with a fixed message naming the
  variable, never the value.
- `build_orchestrator(config)` wires the adapter, the intent client, the read helper and
  the journal, and quiets the SDK's loggers (WARNING); it never sets `ANTHROPIC_LOG`.
"""

import logging
import os
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import httpx2
import pytest
from agentguard_agent.anthropic_model import build_http_client
from agentguard_agent.config import (
    ABSENT_VARIABLES,
    AGENT_KEY,
    ANTHROPIC_API_KEY,
    DEFAULT_JOURNAL,
    DEFAULT_MODEL,
    EGRESS_PROXY_URL,
    GATEWAY_URL,
    JOURNAL,
    MODEL,
    SDK_LOGGERS,
    AgentConfig,
    ConfigError,
    build_orchestrator,
    quiet_sdk_loggers,
)

from agentguard.demo.isolation_probe import FORBIDDEN_ENV_NAMES, SANDBOX_ENV_NAMES

MARKER = "value-marker-5a3c"
AGENT_CREDENTIAL = "ag_" + "a" * 40
MODEL_CREDENTIAL = "offline-test-not-a-key"


def env(**overrides: str | None) -> dict[str, str]:
    base: dict[str, str | None] = {
        GATEWAY_URL: "http://app:8000",
        AGENT_KEY: AGENT_CREDENTIAL,
        ANTHROPIC_API_KEY: MODEL_CREDENTIAL,
    }
    base.update(overrides)
    return {name: value for name, value in base.items() if value is not None}


def test_the_variable_names() -> None:
    # TASK-031 (decision 5): the sandbox's environment is exactly the six variables the
    # configuration reads.
    assert SANDBOX_ENV_NAMES == (
        GATEWAY_URL,
        AGENT_KEY,
        ANTHROPIC_API_KEY,
        MODEL,
        EGRESS_PROXY_URL,
        JOURNAL,
    )
    assert ABSENT_VARIABLES == (
        "ANTHROPIC_CUSTOM_HEADERS",
        "ANTHROPIC_LOG",
        "ANTHROPIC_BASE_URL",
    )
    assert set(ABSENT_VARIABLES) <= set(FORBIDDEN_ENV_NAMES)  # the probe checks them too
    assert (GATEWAY_URL, AGENT_KEY) == ("AGENTGUARD_GATEWAY_URL", "AGENTGUARD_AGENT_KEY")
    assert (ANTHROPIC_API_KEY, MODEL, EGRESS_PROXY_URL, JOURNAL) == (
        "ANTHROPIC_API_KEY",
        "AGENTGUARD_AGENT_MODEL",
        "AGENTGUARD_EGRESS_PROXY_URL",
        "AGENTGUARD_AGENT_JOURNAL",
    )
    assert DEFAULT_MODEL == "claude-haiku-5-5"
    assert Path("/var/lib/agent/agent-journal.sqlite3") == DEFAULT_JOURNAL


def test_a_minimal_environment_and_the_defaults() -> None:
    config = AgentConfig.from_env(env())
    assert config.gateway_url == "http://app:8000"
    assert config.agent_key.get_secret_value() == AGENT_CREDENTIAL
    assert config.anthropic_api_key.get_secret_value() == MODEL_CREDENTIAL
    assert config.model == "claude-haiku-5-5"
    assert config.egress_proxy_url is None
    assert Path("/var/lib/agent/agent-journal.sqlite3") == config.journal_path


def test_every_setting() -> None:
    config = AgentConfig.from_env(
        env(
            **{
                MODEL: "claude-sonnet-5-5",
                EGRESS_PROXY_URL: "http://egress-proxy:3128",
                JOURNAL: "/srv/agent/j.sqlite3",
                GATEWAY_URL: "https://gateway.example:8443/",
            }
        )
    )
    assert config.model == "claude-sonnet-5-5"
    assert config.egress_proxy_url == "http://egress-proxy:3128"
    assert Path("/srv/agent/j.sqlite3") == config.journal_path
    assert config.gateway_url == "https://gateway.example:8443/"


def test_the_config_never_shows_a_key() -> None:
    config = AgentConfig.from_env(env())
    assert AGENT_CREDENTIAL not in repr(config) + str(config)
    assert MODEL_CREDENTIAL not in repr(config) + str(config)


class Recording(Mapping[str, str]):
    """Records every name whose value is read (`read`) and every name only tested for
    membership (`checked`)."""

    def __init__(self, data: dict[str, str]) -> None:
        self._data = data
        self.read: set[str] = set()
        self.checked: set[str] = set()

    @property
    def asked(self) -> set[str]:
        return self.read | self.checked

    def __getitem__(self, key: str) -> str:
        self.read.add(key)
        return self._data[key]

    def get(self, key: str, default: Any = None) -> Any:
        self.read.add(key)
        return self._data.get(key, default)

    def __contains__(self, key: object) -> bool:
        if isinstance(key, str):
            self.checked.add(key)
        return key in self._data

    def __iter__(self) -> Iterator[str]:
        raise AssertionError("the configuration never lists the environment")

    def __len__(self) -> int:
        return len(self._data)


def test_six_variables_are_read_three_checked_for_absence_nothing_else() -> None:
    # TASK-031 (decision 2): the three SDK variables are only checked for presence.
    recording = Recording({**env(), "HTTPS_PROXY": "x", "ANTHROPIC_OTHER": "y"})
    AgentConfig.from_env(recording)
    assert recording.read == {
        GATEWAY_URL,
        AGENT_KEY,
        ANTHROPIC_API_KEY,
        MODEL,
        EGRESS_PROXY_URL,
        JOURNAL,
    }
    assert recording.checked == set(ABSENT_VARIABLES)
    assert recording.asked == recording.read | recording.checked


@pytest.mark.parametrize("name", ABSENT_VARIABLES)
@pytest.mark.parametrize("value", ["", "x", MARKER])
def test_a_present_sdk_variable_is_refused_even_empty(name: str, value: str) -> None:
    with pytest.raises(ConfigError) as caught:
        AgentConfig.from_env(env(**{name: value}))
    error = caught.value
    assert str(error) == f"configuration error: {name} must not be set"
    assert error.variable == name
    assert MARKER not in repr(error) + str(error)
    assert error.__cause__ is None and error.__context__ is None


def test_a_present_sdk_variable_wins_over_a_missing_one() -> None:
    """Fail closed first: the presence check runs before the required variables."""
    with pytest.raises(ConfigError) as caught:
        AgentConfig.from_env({"ANTHROPIC_LOG": "debug"})
    assert caught.value.variable == "ANTHROPIC_LOG"


@pytest.mark.parametrize("name", [GATEWAY_URL, AGENT_KEY, ANTHROPIC_API_KEY])
def test_a_missing_required_variable(name: str) -> None:
    with pytest.raises(ConfigError) as caught:
        AgentConfig.from_env(env(**{name: None}))
    assert str(caught.value) == f"configuration error: {name} is missing or invalid"
    assert caught.value.variable == name


_INVALID: list[tuple[str, str]] = [
    (GATEWAY_URL, ""),
    (GATEWAY_URL, "app:8000"),
    (GATEWAY_URL, "ftp://app:8000"),
    (GATEWAY_URL, "http://user:" + MARKER + "@app:8000"),
    (GATEWAY_URL, "http://app:8000/" + MARKER),
    (GATEWAY_URL, "http://app:8000?" + MARKER),
    (GATEWAY_URL, "http://app:8000#" + MARKER),
    (GATEWAY_URL, "http://app:0"),
    (GATEWAY_URL, "http://app:99999"),
    (GATEWAY_URL, "http://app :8000"),
    (AGENT_KEY, ""),
    (AGENT_KEY, "has " + MARKER),
    (AGENT_KEY, MARKER + "\n"),
    (AGENT_KEY, "x" * 513),
    (ANTHROPIC_API_KEY, ""),
    (ANTHROPIC_API_KEY, "has " + MARKER),
    (ANTHROPIC_API_KEY, MARKER + "\t"),
    (ANTHROPIC_API_KEY, "é" + MARKER),
    (MODEL, ""),
    (MODEL, "Claude-Haiku-" + MARKER),
    (MODEL, "claude haiku"),
    (MODEL, "claude_haiku"),
    (MODEL, "a" * 65),
    (EGRESS_PROXY_URL, ""),
    (EGRESS_PROXY_URL, "https://egress-proxy:3128"),
    (EGRESS_PROXY_URL, "http://egress-proxy"),
    (EGRESS_PROXY_URL, "http://user:" + MARKER + "@egress-proxy:3128"),
    (EGRESS_PROXY_URL, "http://egress-proxy:3128/" + MARKER),
    (EGRESS_PROXY_URL, "http://egress-proxy:3128?" + MARKER),
    (EGRESS_PROXY_URL, "http://egress-proxy:3128/"),
    (EGRESS_PROXY_URL, "http://egress-proxy:0"),
    (EGRESS_PROXY_URL, "http://egress-proxy:65536"),
    (EGRESS_PROXY_URL, "socks5://egress-proxy:1080"),
    (JOURNAL, ""),
    (JOURNAL, "relative/" + MARKER + ".sqlite3"),
    (JOURNAL, "/var/lib/agent/\x00" + MARKER),
    (JOURNAL, "/"),
]


@pytest.mark.parametrize(("name", "value"), _INVALID, ids=[f"{n}={v[:24]!r}" for n, v in _INVALID])
def test_an_invalid_value_names_the_variable_never_the_value(name: str, value: str) -> None:
    with pytest.raises(ConfigError) as caught:
        AgentConfig.from_env(env(**{name: value}))
    error = caught.value
    assert str(error) == f"configuration error: {name} is missing or invalid"
    assert error.variable == name
    assert MARKER not in repr(error) + str(error)
    if value:
        assert value not in str(error)
    assert error.__cause__ is None and error.__context__ is None


@pytest.mark.parametrize(
    "value", ["http://egress-proxy:3128", "http://10.0.0.7:1", "http://proxy.internal:65535"]
)
def test_valid_proxy_urls(value: str) -> None:
    assert AgentConfig.from_env(env(**{EGRESS_PROXY_URL: value})).egress_proxy_url == value


@pytest.mark.parametrize("value", ["claude-haiku-5-5", "claude-opus-5-5", "a", "x" * 64, "m.1-2"])
def test_valid_models(value: str) -> None:
    assert AgentConfig.from_env(env(**{MODEL: value})).model == value


# --- the loggers and the factory ------------------------------------------------------------


@pytest.fixture
def sdk_logger_levels() -> Iterator[None]:
    loggers = [logging.getLogger(name) for name in SDK_LOGGERS]
    levels = [logger.level for logger in loggers]
    yield
    for logger, level in zip(loggers, levels, strict=True):
        logger.setLevel(level)


@pytest.mark.usefixtures("sdk_logger_levels")
def test_quiet_sdk_loggers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANTHROPIC_LOG", raising=False)
    assert SDK_LOGGERS == ("anthropic", "httpx2", "httpcore2", "httpx", "httpcore")
    for name in SDK_LOGGERS:
        logging.getLogger(name).setLevel(logging.DEBUG)
    quiet_sdk_loggers()
    assert [logging.getLogger(name).level for name in SDK_LOGGERS] == [logging.WARNING] * 5
    assert "ANTHROPIC_LOG" not in os.environ


@pytest.mark.usefixtures("sdk_logger_levels")
def test_build_orchestrator_wires_the_pieces(tmp_path: Path) -> None:
    answer = {
        "id": "msg_offline_000002",
        "type": "message",
        "role": "assistant",
        "model": DEFAULT_MODEL,
        "content": [{"type": "text", "text": "hello from the adapter"}],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": 3, "output_tokens": 4},
    }
    requests: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return httpx2.Response(200, json=answer)

    journal = tmp_path / "agent-journal.sqlite3"
    config = AgentConfig.from_env(
        env(**{GATEWAY_URL: "http://gateway.invalid", JOURNAL: str(journal)})
    )
    for name in SDK_LOGGERS:
        logging.getLogger(name).setLevel(logging.NOTSET)
    client = build_http_client(None, transport=httpx2.MockTransport(handler))
    orchestrator = build_orchestrator(config, http_client=client)
    try:
        assert orchestrator.handle_user_message("hi") == "hello from the adapter"
        assert journal.exists()  # the journal was opened at its configured path
        [request] = requests
        assert request.headers.get("authorization", request.headers.get("x-api-key", "")).endswith(
            MODEL_CREDENTIAL
        )
        assert [logging.getLogger(name).level for name in SDK_LOGGERS] == [logging.WARNING] * 5
    finally:
        orchestrator._journal.close()  # the factory hands over pieces it opened
        orchestrator._intents.close()  # type: ignore[attr-defined]
        orchestrator._reader.close()  # type: ignore[attr-defined]
        orchestrator._model.close()  # type: ignore[attr-defined]
