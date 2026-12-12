"""The agent's configuration and its factory (ADR-003 D5, Amendment 2).

`AgentConfig.from_env(environ)` reads exactly these variables, strictly:

| Variable | Required | Rule |
|---|---|---|
| `AGENTGUARD_GATEWAY_URL` | yes | `http(s)://host[:port][/]`: no credentials, path, query |
| `AGENTGUARD_AGENT_KEY` | yes | 1-512 printable ASCII characters, no whitespace (`SecretStr`) |
| `ANTHROPIC_API_KEY` | yes | the same rule (`SecretStr`) |
| `AGENTGUARD_AGENT_MODEL` | no, `claude-haiku-5-5` | `^[a-z0-9.-]{1,64}$` |
| `AGENTGUARD_EGRESS_PROXY_URL` | no, none | `http://host:port` only: no credentials, path, query |
| `AGENTGUARD_AGENT_JOURNAL` | no, `/var/lib/agent/agent-journal.sqlite3` | an absolute file path |

These six are exactly the demo sandbox's environment
(`agentguard.demo.isolation_probe.SANDBOX_ENV_NAMES`, TASK-031). A missing or invalid
value raises `ConfigError` with a fixed message naming the variable, never its value. An
empty value is invalid (an optional variable is either absent or valid).

Three more names are only checked for **presence**, first (TASK-031, decision 2: fail
closed): `ANTHROPIC_CUSTOM_HEADERS`, `ANTHROPIC_LOG` and `ANTHROPIC_BASE_URL`
(`ABSENT_VARIABLES`). The adapter never reads the environment, but the SDK would; if
one is present, even empty, `from_env` raises `ConfigError` (`configuration error:
<NAME> must not be set`). Their values are never read.

`build_orchestrator(config)` quiets the SDK's and the HTTP libraries' loggers
(`quiet_sdk_loggers`: WARNING; `ANTHROPIC_LOG` is never set) and wires `AnthropicModel`,
`IntentClient`, `OrderReader` and `Journal` into an `Orchestrator`. It opens the journal
(the exclusive lock) bound to `AGENTGUARD_GATEWAY_URL` (TASK-035: a journal created for
another gateway raises `JournalBindingError`). The interactive entry point is
`agentguard_agent.__main__` (TASK-031).
"""

import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from pydantic import SecretStr

from agentguard.client.intent import IntentClient
from agentguard.client.read import OrderReader
from agentguard_agent.anthropic_model import AnthropicModel, HttpClient
from agentguard_agent.journal import Journal
from agentguard_agent.orchestrator import Orchestrator

GATEWAY_URL: Final = "AGENTGUARD_GATEWAY_URL"
AGENT_KEY: Final = "AGENTGUARD_AGENT_KEY"
ANTHROPIC_API_KEY: Final = "ANTHROPIC_API_KEY"
MODEL: Final = "AGENTGUARD_AGENT_MODEL"
EGRESS_PROXY_URL: Final = "AGENTGUARD_EGRESS_PROXY_URL"
JOURNAL: Final = "AGENTGUARD_AGENT_JOURNAL"

# Checked for presence only, never read (TASK-031, decision 2): each would change what
# the SDK sends or logs, or where.
ABSENT_VARIABLES: Final = ("ANTHROPIC_CUSTOM_HEADERS", "ANTHROPIC_LOG", "ANTHROPIC_BASE_URL")

DEFAULT_MODEL: Final = "claude-haiku-5-5"
DEFAULT_JOURNAL: Final = Path("/var/lib/agent/agent-journal.sqlite3")

# The SDK's logger, its HTTP library's, and httpx's (the gateway client's).
SDK_LOGGERS: Final = ("anthropic", "httpx2", "httpcore2", "httpx", "httpcore")

_HOST: Final = r"(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]{2,45}\])"
_GATEWAY: Final = re.compile(rf"https?://{_HOST}(?::(?P<port>[0-9]{{1,5}}))?/?")
_PROXY: Final = re.compile(rf"http://{_HOST}:(?P<port>[0-9]{{1,5}})")
_CREDENTIAL: Final = re.compile(r"[\x21-\x7e]{1,512}")
_MODEL: Final = re.compile(r"[a-z0-9.-]{1,64}")


class ConfigError(Exception):
    """A missing, invalid or forbidden variable. The message names the variable, never
    the value."""

    def __init__(self, variable: str, problem: str = "is missing or invalid") -> None:
        super().__init__(f"configuration error: {variable} {problem}")
        self.variable = variable


def _absent(environ: Mapping[str, str]) -> None:
    """Fail closed if an SDK variable is present, even empty (membership only)."""
    for name in ABSENT_VARIABLES:
        if name in environ:
            raise ConfigError(name, "must not be set")


def _port_ok(match: re.Match[str] | None) -> bool:
    if match is None:
        return False
    port = match.group("port")
    return port is None or 1 <= int(port) <= 65535


def _required(environ: Mapping[str, str], name: str) -> str:
    value = environ.get(name)
    if value is None:
        raise ConfigError(name)
    return value


def _gateway_url(environ: Mapping[str, str]) -> str:
    value = _required(environ, GATEWAY_URL)
    if not _port_ok(_GATEWAY.fullmatch(value)):
        raise ConfigError(GATEWAY_URL)
    return value


def _credential(environ: Mapping[str, str], name: str) -> SecretStr:
    value = _required(environ, name)
    if not _CREDENTIAL.fullmatch(value):
        raise ConfigError(name)
    return SecretStr(value)


def _model(environ: Mapping[str, str]) -> str:
    value = environ.get(MODEL)
    if value is None:
        return DEFAULT_MODEL
    if not _MODEL.fullmatch(value):
        raise ConfigError(MODEL)
    return value


def _proxy(environ: Mapping[str, str]) -> str | None:
    value = environ.get(EGRESS_PROXY_URL)
    if value is None:
        return None
    if not _port_ok(_PROXY.fullmatch(value)):
        raise ConfigError(EGRESS_PROXY_URL)
    return value


def _journal(environ: Mapping[str, str]) -> Path:
    value = environ.get(JOURNAL)
    if value is None:
        return DEFAULT_JOURNAL
    path = Path(value)
    if not value or "\x00" in value or not path.is_absolute() or path.name == "":
        raise ConfigError(JOURNAL)
    return path


@dataclass(frozen=True, slots=True)
class AgentConfig:
    gateway_url: str
    agent_key: SecretStr
    anthropic_api_key: SecretStr
    model: str
    egress_proxy_url: str | None
    journal_path: Path

    @classmethod
    def from_env(cls, environ: Mapping[str, str]) -> "AgentConfig":
        _absent(environ)
        return cls(
            gateway_url=_gateway_url(environ),
            agent_key=_credential(environ, AGENT_KEY),
            anthropic_api_key=_credential(environ, ANTHROPIC_API_KEY),
            model=_model(environ),
            egress_proxy_url=_proxy(environ),
            journal_path=_journal(environ),
        )


def quiet_sdk_loggers() -> None:
    """The entry point's logging setting: the SDK's and the HTTP libraries' loggers at
    WARNING, so no request or response detail is ever logged (docs/LOGGING.md)."""
    for name in SDK_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)


def build_orchestrator(
    config: AgentConfig, *, http_client: HttpClient | None = None
) -> Orchestrator:
    """The orchestrator wired from `config`. `http_client` replaces the adapter's own
    explicitly built client (offline tests only)."""
    quiet_sdk_loggers()
    # The journal first (TASK-031): if it is locked or cannot be opened, nothing else
    # has been built.
    # Bound to the gateway URL (TASK-035): a journal of another gateway is refused here.
    journal = Journal(config.journal_path, gateway_url=config.gateway_url)
    try:
        model = AnthropicModel(
            config.anthropic_api_key,
            config.model,
            proxy_url=config.egress_proxy_url,
            http_client=http_client,
        )
        intents = IntentClient(config.gateway_url, config.agent_key)
        reader = OrderReader(config.gateway_url, config.agent_key)
    except BaseException:
        journal.close()
        raise
    return Orchestrator(model, intents, reader, journal)
