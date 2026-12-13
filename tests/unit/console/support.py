"""Helpers for the console's unit tests (TASK-039): no network and no database (the store and
the gateway are replaced by fakes; TASK-041, TASK-042).

`call` drives the ASGI app directly, so a test controls every header byte: a missing or
repeated `Host`, two `Cookie` headers, the body kept for `HEAD`. Tokens are generated when
a test runs; none is written here.
"""

import asyncio
import dataclasses
import secrets
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import unquote, urlencode

from pydantic import SecretStr
from starlette.types import ASGIApp, Message, Scope

from agentguard.config import Settings
from agentguard.console.app import ConsoleApp, create_app
from tests.unit.console.fakes import (
    CountingHasher,
    FakeGateway,
    MemoryDatabase,
    fake_passwords,
)

HOST = "127.0.0.1:8002"
ORIGIN = f"http://{HOST}"
LANGUAGES = ("es", "en")
FORM = "application/x-www-form-urlencoded"
Headers = Sequence[tuple[str, str]]


def flat(value: object, path: str = "") -> Iterator[tuple[str, str]]:
    """Every string of a catalogue with its path, such as `review.situations.waiting.chip`."""
    if isinstance(value, str):
        yield path, value
        return
    if dataclasses.is_dataclass(value):
        fields = dataclasses.fields(value)
        items = [(field.name, getattr(value, field.name)) for field in fields]
    elif isinstance(value, Mapping):
        items = [(str(key), item) for key, item in value.items()]
    else:
        assert isinstance(value, tuple | list), path
        items = [(str(index), item) for index, item in enumerate(value)]
    for name, item in items:
        yield from flat(item, f"{path}.{name}" if path else name)


class FakeGatewayProbe:
    def __init__(self, *, up: bool = True, error: Exception | None = None) -> None:
        self.up = up
        self.error = error

    async def reachable(self) -> bool:
        if self.error is not None:
            raise self.error
        return self.up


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
    database: MemoryDatabase | None = None,
    gateway: FakeGateway | None = None,
    hasher: CountingHasher | None = None,
) -> ConsoleApp:
    return create_app(
        settings(),
        gateway_probe=probe or FakeGatewayProbe(),
        gateway=gateway or FakeGateway(),
        database=database or MemoryDatabase(),
        passwords=fake_passwords(hasher or CountingHasher()),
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


async def acall(
    app: ASGIApp,
    method: str,
    target: str,
    headers: Headers = (),
    body: bytes = b"",
    *,
    host: str | None = HOST,
    chunk: int = 65536,
    peer: str = "203.0.113.7",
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
        "client": (peer, 50000),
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

    await app(scope, receive, send)
    [start] = [m for m in outgoing if m["type"] == "http.response.start"]
    content = b"".join(m.get("body", b"") for m in outgoing if m["type"] == "http.response.body")
    return Answer(
        start["status"],
        [(n.decode("latin-1").lower(), v.decode("latin-1")) for n, v in start["headers"]],
        content,
    )


def call(
    app: ASGIApp,
    method: str,
    target: str,
    headers: Headers = (),
    body: bytes = b"",
    *,
    host: str | None = HOST,
    chunk: int = 65536,
    peer: str = "203.0.113.7",
) -> Answer:
    return asyncio.run(acall(app, method, target, headers, body, host=host, chunk=chunk, peer=peer))


def post_form(
    app: ASGIApp,
    target: str,
    fields: Sequence[tuple[str, str]],
    headers: Headers = (("origin", ORIGIN),),
    *,
    peer: str = "203.0.113.7",
) -> Answer:
    body = urlencode(fields).encode("ascii")
    sent = [("content-type", FORM), ("content-length", str(len(body))), *headers]
    return call(app, "POST", target, sent, body, peer=peer)


def session_headers(token: str) -> list[tuple[str, str]]:
    """What a signed-in browser sends with a form."""
    return [("origin", ORIGIN), ("cookie", f"ag_console={token}")]
