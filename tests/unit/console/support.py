"""Helpers for the console's unit tests (TASK-039): no network and no database (the store is
replaced by a fake; TASK-041).

`call` drives the ASGI app directly, so a test controls every header byte: a missing or
repeated `Host`, two `Cookie` headers, the body kept for `HEAD`. Tokens are generated when
a test runs; none is written here.
"""

import asyncio
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import unquote, urlencode

from pydantic import SecretStr
from starlette.types import ASGIApp, Message, Scope

from agentguard.config import Settings
from agentguard.console.app import ConsoleApp, create_app
from agentguard.console.session import SessionLookup, no_session

HOST = "127.0.0.1:8002"
ORIGIN = f"http://{HOST}"
LANGUAGES = ("es", "en")
FORM = "application/x-www-form-urlencoded"
Headers = Sequence[tuple[str, str]]


class FakeGatewayProbe:
    def __init__(self, *, up: bool = True, error: Exception | None = None) -> None:
        self.up = up
        self.error = error

    async def reachable(self) -> bool:
        if self.error is not None:
            raise self.error
        return self.up


class FakeDatabase(FakeGatewayProbe):
    """The console's store, as far as `/readyz` uses it."""


def database_url(login: str = "console_app") -> SecretStr:
    """A URL nothing connects to: building an engine opens no connection."""
    return SecretStr(
        f"postgresql+psycopg://{login}:{secrets.token_urlsafe(32)}@db.invalid:5432/agentguard"
    )


def settings(**changes: object) -> Settings:
    values: dict[str, object] = {
        "console_origin": ORIGIN,
        "console_token": SecretStr(secrets.token_urlsafe(32)),
        "console_database_url": database_url(),
    }
    return Settings.model_validate(values | changes)


def console(
    *,
    probe: FakeGatewayProbe | None = None,
    database: FakeDatabase | None = None,
    session_lookup: SessionLookup = no_session,
) -> ConsoleApp:
    return create_app(
        settings(),
        gateway_probe=probe or FakeGatewayProbe(),
        database=database or FakeDatabase(),
        session_lookup=session_lookup,
    )


@dataclass(frozen=True)
class Answer:
    status: int
    headers: list[tuple[str, str]]
    body: bytes

    def all(self, name: str) -> list[str]:
        return [value for found, value in self.headers if found == name.lower()]

    def one(self, name: str) -> str:
        [value] = self.all(name)
        return value

    @property
    def text(self) -> str:
        return self.body.decode("utf-8")


def call(
    app: ASGIApp,
    method: str,
    target: str,
    headers: Headers = (),
    body: bytes = b"",
    *,
    host: str | None = HOST,
    chunk: int = 65536,
) -> Answer:
    """One request. `host=None` sends no `Host`; `target` may have a query and escapes."""
    raw_path, _, query = target.partition("?")
    sent = [] if host is None else [("host", host)]
    sent += [(name.lower(), value) for name, value in headers]
    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": unquote(raw_path),
        "raw_path": raw_path.encode("ascii"),
        "query_string": query.encode("ascii"),
        "root_path": "",
        "headers": [(n.encode("latin-1"), v.encode("latin-1")) for n, v in sent],
        "client": ("203.0.113.7", 50000),
        "server": ("0.0.0.0", 8002),  # noqa: S104 - what the container's listener reports
    }
    chunks = [body[i : i + chunk] for i in range(0, len(body), chunk)] or [b""]
    incoming: list[Message] = [
        {"type": "http.request", "body": part, "more_body": index < len(chunks) - 1}
        for index, part in enumerate(chunks)
    ]
    outgoing: list[Message] = []

    async def receive() -> Message:
        return incoming.pop(0) if incoming else {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        outgoing.append(message)

    asyncio.run(app(scope, receive, send))
    [start] = [m for m in outgoing if m["type"] == "http.response.start"]
    content = b"".join(m.get("body", b"") for m in outgoing if m["type"] == "http.response.body")
    return Answer(
        start["status"],
        [(n.decode("latin-1").lower(), v.decode("latin-1")) for n, v in start["headers"]],
        content,
    )


def post_form(
    app: ASGIApp,
    target: str,
    fields: Sequence[tuple[str, str]],
    headers: Headers = (("origin", ORIGIN),),
) -> Answer:
    body = urlencode(fields).encode("ascii")
    sent = [("content-type", FORM), ("content-length", str(len(body))), *headers]
    return call(app, "POST", target, sent, body)
