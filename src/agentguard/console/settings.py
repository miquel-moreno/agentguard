"""The console's validated configuration (ADR-004 §3; Amendment 1, DR-01 and DR-10).

Every refusal is a `ConfigurationError` with a fixed text that names the setting and never
its value; the launcher prints it and exits 2.

- AGENTGUARD_CONSOLE_ORIGIN: exactly `http://127.0.0.1:<port>` or `http://localhost:<port>`.
  Anything else, HTTPS included, is refused: v0.2 supports the local profile only. Port 80
  is refused too, because browsers leave it out of `Host` and `Origin`, so the exact
  comparison could never succeed.
- AGENTGUARD_CONSOLE_TOKEN: the form of `secrets.token_urlsafe(32)`; a development value is
  refused with AGENTGUARD_ENV=prod.
- AGENTGUARD_CONSOLE_TIMEZONE: a zone `zoneinfo` knows.
- AGENTGUARD_CONSOLE_GATEWAY_URL: `http://<service>:<port>`, where `<service>` is one DNS
  label that starts with a letter: a name on the internal network, never an address, a
  public domain, `localhost` or a URL with credentials.
- AGENTGUARD_CONSOLE_DATABASE_URL: a URL of the login `console_app` and of no other one
  (TASK-041); a development password is refused with AGENTGUARD_ENV=prod.
- AGENTGUARD_CONSOLE_SESSION_IDLE_SECONDS (60 to 1800) and
  AGENTGUARD_CONSOLE_SESSION_ABSOLUTE_SECONDS (300 to 28800): the range is checked by
  `Settings`; with AGENTGUARD_ENV=prod only the defaults start (TASK-042).
"""

import re
from dataclasses import dataclass
from typing import Final
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import SecretStr

from agentguard.config import (
    CONSOLE_DATABASE_SECRETS,
    CONSOLE_SECRETS,
    ConfigurationError,
    Settings,
    refuse_changed_session_durations,
    refuse_debug_outside_dev_or_test,
    refuse_development_secrets,
    refuse_test_hooks_outside_test,
    require_console_database_url,
    require_console_token,
)

_PORT: Final = r"(?P<port>[1-9][0-9]{0,4})"
_ORIGIN: Final = re.compile(rf"http://(?P<host>(?:127\.0\.0\.1|localhost):{_PORT})")
_GATEWAY_URL: Final = re.compile(
    rf"http://(?P<name>[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?):{_PORT}", flags=re.ASCII
)
_MAX_PORT: Final = 65535
_DEFAULT_HTTP_PORT: Final = 80

ORIGIN_MESSAGE: Final = (
    "AGENTGUARD_CONSOLE_ORIGIN must be exactly http://127.0.0.1:<port> or "
    "http://localhost:<port> (no path, no trailing slash, not port 80)"
)
TIMEZONE_MESSAGE: Final = "AGENTGUARD_CONSOLE_TIMEZONE must be a known time zone name"
GATEWAY_URL_MESSAGE: Final = (
    "AGENTGUARD_CONSOLE_GATEWAY_URL must be http://<service>:<port>, with a service name "
    "of the internal network and no credentials or path"
)


@dataclass(frozen=True)
class ConsoleConfig:
    origin: str  # the one exact origin
    host: str  # its host:port, the one exact `Host`
    token: SecretStr  # the service token towards the gateway
    timezone: ZoneInfo
    gateway_url: str
    session_idle_seconds: int
    session_absolute_seconds: int


def _origin_host(origin: str | None) -> str:
    match = None if origin is None else _ORIGIN.fullmatch(origin)
    if match is None or int(match["port"]) > _MAX_PORT or int(match["port"]) == _DEFAULT_HTTP_PORT:
        raise ConfigurationError(ORIGIN_MESSAGE)
    return match["host"]


def _timezone(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError):  # OSError: a directory ("Europe")
        raise ConfigurationError(TIMEZONE_MESSAGE) from None


def _gateway_url(url: str) -> str:
    match = _GATEWAY_URL.fullmatch(url)
    if match is None or int(match["port"]) > _MAX_PORT or match["name"] == "localhost":
        raise ConfigurationError(GATEWAY_URL_MESSAGE)
    return url


def console_config(settings: Settings) -> ConsoleConfig:
    """The validated configuration, or ConfigurationError."""
    refuse_test_hooks_outside_test(settings)
    refuse_debug_outside_dev_or_test(settings)
    refuse_development_secrets(settings, (*CONSOLE_SECRETS, *CONSOLE_DATABASE_SECRETS))
    refuse_changed_session_durations(settings)
    token = require_console_token(settings)
    require_console_database_url(settings)  # `console.store` reads it from the settings
    host = _origin_host(settings.console_origin)
    return ConsoleConfig(
        origin=f"http://{host}",
        host=host,
        token=token,
        timezone=_timezone(settings.console_timezone),
        gateway_url=_gateway_url(settings.console_gateway_url),
        session_idle_seconds=settings.console_session_idle_seconds,
        session_absolute_seconds=settings.console_session_absolute_seconds,
    )
