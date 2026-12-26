"""The console and the gateway on real servers, against one module database (TASK-042).

`serving_stack` runs both applications in this process, each with its own database login
(`console_app`, `gateway_app`), the console calling the gateway over TCP. `Browser` sends the
requests of a browser and keeps its one cookie.

**Pause points.** The console's image must not contain a hook (`agentguard.testing` is in the
package, but the console never imports it: tests/unit/console/test_console_packaging.py).
`PausingStore` is the console's real store, with its empty `_pause` method replaced. It lives
here, in `tests/`, and starts only where the repository's other pause points may be installed
(AGENTGUARD_ENV=test and AGENTGUARD_TEST_HOOKS=1; `enable_pause_points`).

Accounts are made with the functions of the account CLI. Passwords are generated when a test
runs and are never printed.
"""

import http.client
import re
import secrets
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

from pydantic import SecretStr
from sqlalchemy import Engine, text

from agentguard.config import Settings, pause_points_permitted
from agentguard.console import app as console_app
from agentguard.console.gateway import DECISION_TIMEOUT_SECONDS, HttpGateway
from agentguard.console.passwords import Passwords
from agentguard.console.session import csrf_token, token_hash
from agentguard.console.store import ConsoleStore
from agentguard.domain.accounts import account_throttle_key
from agentguard.executor.client import ExecutorClient
from agentguard.main import create_app as create_gateway
from agentguard.persistence.accounts import CreateResult, ResetResult, create_account, reset_account
from agentguard.testing.hooks import PausePointsNotAllowedError
from tests.integration.revocation_support import as_admin, scalar
from tests.integration.services import Tenant, make_reviewer
from tests.realserver import Listener, ServerLogs, listen, serving
from tests.support import UnusedExecutor

HOST = "127.0.0.1:8002"
ORIGIN = f"http://{HOST}"
OPERATOR = "ops.alice"
HASHER = Passwords()
GATEWAY_SESSION = "/internal/v1/console/session"


class PausingStore(ConsoleStore):
    """The console's store with pause points. `points` may be changed between requests."""

    def __init__(self, engine: Engine) -> None:
        if not pause_points_permitted(Settings()):
            raise PausePointsNotAllowedError
        super().__init__(engine)
        self.points: dict[str, Callable[[], None]] = {}

    def _pause(self, point: str) -> None:
        callback = self.points.get(point)
        if callback is not None:
            callback()


@dataclass(frozen=True)
class Reply:
    status: int
    headers: list[tuple[str, str]]
    body: bytes

    def all(self, name: str) -> list[str]:
        return [value for found, value in self.headers if found.lower() == name]

    @property
    def location(self) -> str:
        [value] = self.all("location")
        return value

    @property
    def text(self) -> str:
        return self.body.decode("utf-8")


def request(
    listener: Listener,
    method: str,
    path: str,
    headers: Mapping[str, str],
    body: str | None = None,
) -> Reply:
    """One request on its own connection: no cookie jar, no redirect, no proxy."""
    connection = http.client.HTTPConnection(listener.host, listener.port, timeout=30)
    try:
        connection.request(method, path, body, dict(headers))
        answer = connection.getresponse()
        return Reply(answer.status, answer.getheaders(), answer.read())
    finally:
        connection.close()


@dataclass
class Stack:
    console: Listener
    gateway: Listener
    service_token: str
    store: PausingStore
    logs: ServerLogs

    def ask_gateway(self, session_token: str | None) -> Reply:
        """The gateway-side probe: what `GET /session` says of a browser's session."""
        headers = {"Authorization": f"Bearer {self.service_token}"}
        if session_token is not None:
            headers["X-Console-Session"] = session_token
        return request(self.gateway, "GET", GATEWAY_SESSION, headers)

    def admitted_by_gateway(self, session_token: str | None) -> bool:
        answer = self.ask_gateway(session_token)
        assert answer.status in (200, 401)
        assert answer.status == 200 or '"code":"SESSION_INVALID"' in answer.text
        return answer.status == 200


class Browser:
    def __init__(self, stack: Stack, language: str = "es") -> None:
        self.stack = stack
        self.language = language
        self.cookie: str | None = None

    def send(
        self, method: str, path: str, form: Mapping[str, str] | None = None, **headers: str
    ) -> Reply:
        sent = {"Host": HOST, **headers}
        if self.cookie is not None:
            sent["Cookie"] = f"ag_console={self.cookie}"
        body = None
        if method == "POST":
            sent |= {"Origin": ORIGIN, "Content-Type": "application/x-www-form-urlencoded"}
            body = urlencode(form or {})
        answer = request(self.stack.console, method, path, sent, body)
        for value in answer.all("set-cookie"):
            match = re.match(r"ag_console=([^;]*)", value)
            if match is not None:
                self.cookie = match[1] or None
        return answer

    def get(self, page: str = "") -> Reply:
        return self.send("GET", f"/{self.language}/{page}")

    def post(self, page: str, form: Mapping[str, str] | None = None) -> Reply:
        """With the form token of the current cookie."""
        token = {} if self.cookie is None else {"csrf_token": csrf_token(self.cookie)}
        return self.send("POST", f"/{self.language}/{page}", {**(form or {}), **token})

    def sign_in(self, login: str, password: str, **headers: str) -> Reply:
        form = {"login": login, "password": password, "next": f"/{self.language}/"}
        return self.send("POST", f"/{self.language}/sign-in", form, **headers)

    def change_password(self, current: str, new: str) -> Reply:
        return self.post("password", {"current": current, "new": new, "confirm": new})

    def on_home(self) -> bool:
        answer = self.get()
        assert answer.status in (200, 303)
        return answer.status == 200


@contextmanager
def serving_stack(
    console_engine: Engine,
    gateway_engine: Engine,
    passwords: Passwords = HASHER,
    executor_client: ExecutorClient | None = None,
    decision_timeout_seconds: float = DECISION_TIMEOUT_SECONDS,
    **changes: int,
) -> Iterator[Stack]:
    """`changes`: session durations (`console_session_idle_seconds`, …). `executor_client`:
    for the decisions of TASK-044 (an approval is dispatched); none is ever called without.
    `decision_timeout_seconds`: shorter for the tests of a lost answer."""
    service_token = secrets.token_urlsafe(32)
    common: dict[str, Any] = {"console_token": SecretStr(service_token), **changes}
    gateway_settings = Settings(
        database_url=gateway_engine.url.render_as_string(hide_password=False),
        executor_token=SecretStr(secrets.token_urlsafe(32)),
        **common,
    )
    console_settings = Settings(
        console_origin=ORIGIN,
        console_database_url=SecretStr(console_engine.url.render_as_string(hide_password=False)),
        **common,
    )
    console, gateway = listen(), listen()
    store = PausingStore(console_engine)
    console_asgi = console_app.create_app(
        console_settings,
        # Over TCP to the other server. The setting itself only takes a Compose service name.
        gateway=HttpGateway(
            gateway.base_url,
            SecretStr(service_token),
            decision_timeout_seconds=decision_timeout_seconds,
        ),
        database=store,
        passwords=passwords,
    )
    gateway_asgi = create_gateway(
        gateway_settings, executor_client=executor_client or UnusedExecutor()
    )
    with serving((console, console_asgi), (gateway, gateway_asgi)) as logs:
        yield Stack(console, gateway, service_token, store, logs)


# --- accounts -----------------------------------------------------------------------------


def new_password() -> str:
    """Passes every rule: 20 random letters and digits in groups."""
    return "-".join(secrets.token_hex(3) for _ in range(4))


class Person:
    """A reviewer of `tenant` with a console account whose password is `password`."""

    def __init__(
        self, admin: Engine, tenant: Tenant, *, temporary: bool = False, login: str | None = None
    ) -> None:
        self.admin = admin
        self.tenant = tenant
        self.reviewer = make_reviewer(admin, tenant, f"reviewer-{uuid.uuid4().hex[:8]}")
        self.login = login or f"login-{uuid.uuid4().hex[:12]}"
        self.password = new_password()
        created = create_account(
            admin,
            tenant_slug=tenant.slug,
            reviewer_name=self.reviewer.name,
            login_name=self.login,
            password_hash=HASHER.hash(self.password),
            operator=OPERATOR,
        )
        assert created is CreateResult.CREATED
        if not temporary:
            self.update("must_change_password = false, initial_password_expires_at = NULL")

    def update(self, assignments: str) -> None:
        """A fixed SET list, as the owner."""
        as_admin(
            self.admin,
            f"UPDATE console.accounts SET {assignments} WHERE login_name = :l",  # noqa: S608
            l=self.login,
        )

    def row(self) -> Any:
        with self.admin.connect() as connection:
            return connection.execute(
                text("SELECT * FROM console.accounts WHERE login_name = :l"), {"l": self.login}
            ).one()

    def reset(self) -> str:
        """As `accounts reset`; the new temporary password."""
        password = new_password()
        result = reset_account(
            self.admin,
            tenant_slug=self.tenant.slug,
            login_name=self.login,
            password_hash=HASHER.hash(password),
            operator=OPERATOR,
        )
        assert result is ResetResult.RESET
        return password

    def sessions(self) -> list[Any]:
        with self.admin.connect() as connection:
            return list(
                connection.execute(
                    text(
                        "SELECT s.* FROM console.sessions s "
                        "JOIN console.accounts a ON a.id = s.account_id "
                        "WHERE a.login_name = :l ORDER BY s.created_at"
                    ),
                    {"l": self.login},
                ).all()
            )

    def live_sessions(self) -> int:
        """Sessions that some service could still admit."""
        generation = self.row().credential_generation
        return sum(
            s.revoked_at is None and s.credential_generation == generation for s in self.sessions()
        )

    def events(self) -> list[tuple[str, str]]:
        with self.admin.connect() as connection:
            rows = connection.execute(
                text(
                    "SELECT event_type, reason_code FROM console.security_events "
                    "WHERE account_id = :a ORDER BY id"
                ),
                {"a": self.row().id},
            ).all()
        return [(row.event_type, row.reason_code) for row in rows]

    def failures(self) -> int:
        found: int = scalar(
            self.admin,
            "SELECT coalesce(max(consecutive_failures), 0) FROM console.sign_in_throttle "
            "WHERE kind = 'account' AND key_hash = :k",
            k=account_throttle_key(self.login),
        )
        return found

    def set_failures(self, failures: int) -> None:
        """The counter as after `failures` failures whose last wait is over."""
        as_admin(
            self.admin,
            "INSERT INTO console.sign_in_throttle (kind, key_hash, consecutive_failures) "
            "VALUES ('account', :k, :n) ON CONFLICT (kind, key_hash) DO UPDATE "
            "SET consecutive_failures = :n, blocked_until = NULL",
            k=account_throttle_key(self.login),
            n=failures,
        )


def expire(admin: Engine, session_token: str, column: str) -> None:
    """Move the session into the past, so that `column` (a fixed name) has just passed."""
    assert column in ("idle_expires_at", "absolute_expires_at")
    past = "clock_timestamp() - interval '1 millisecond'"
    also = f", absolute_expires_at = {past}" if column == "absolute_expires_at" else ""
    as_admin(
        admin,
        "UPDATE console.sessions SET created_at = created_at - interval '1 day', "  # noqa: S608
        f"idle_expires_at = {past}{also} WHERE token_hash = :h",
        h=token_hash(session_token),
    )
