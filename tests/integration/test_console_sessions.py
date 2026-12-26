"""Integration (owner-run): signing in to the console, its sessions and the gateway's check of
them, against PostgreSQL and over TCP (TASK-042; ADR-004 §5, §6, §7; Amendment 1 DR-02, DR-07).

The races are in `test_console_races.py`.
"""

import json
import re
import secrets
import uuid
from collections.abc import Callable, Iterator

import argon2
import pytest
from fastapi.routing import APIRoute
from sqlalchemy import Engine, text

from agentguard.api.console import router
from agentguard.console.catalogue import CATALOGUE
from agentguard.console.routes_matrix import ROUTE_MATRIX, Auth
from agentguard.console.session import csrf_token, token_hash
from agentguard.domain.accounts import (
    account_throttle_key,
    source_throttle_key,
    unknown_login_throttle_key,
)
from tests.integration.console_support import (
    GATEWAY_SESSION,
    Browser,
    Person,
    Reply,
    Stack,
    expire,
    new_password,
    request,
    serving_stack,
)
from tests.integration.faults import api_key
from tests.integration.revocation_support import as_admin, enable_pause_points, scalar
from tests.integration.services import Tenant, make_reviewer, make_tenant

pytestmark = pytest.mark.integration

GATEWAY_APPROVAL = "/internal/v1/console/approvals/{approval_id}"
SESSION_ROUTES = [
    (row.method, row.path.replace("{lang}", language).replace("{id}", str(uuid.uuid4())))
    for row in ROUTE_MATRIX
    for language in ("es", "en")
    if row.implemented and row.auth is Auth.SESSION
]


@pytest.fixture(autouse=True)
def _hooks(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from enable_pause_points(monkeypatch)


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    # Every test comes from 127.0.0.1: without this they would share one source counter.
    as_admin(module_engine, "DELETE FROM console.sign_in_throttle")
    return make_tenant(module_engine)


@pytest.fixture
def stack(tenant: Tenant, console_engine: Engine, gateway_engine: Engine) -> Iterator[Stack]:
    with serving_stack(console_engine, gateway_engine) as running:
        yield running


@pytest.fixture
def alice(module_engine: Engine, tenant: Tenant) -> Person:
    return Person(module_engine, tenant)


@pytest.fixture
def newcomer(module_engine: Engine, tenant: Tenant) -> Person:
    return Person(module_engine, tenant, temporary=True)


def _signed_in(stack: Stack, person: Person) -> Browser:
    browser = Browser(stack)
    assert browser.sign_in(person.login, person.password).status == 303
    return browser


# --- the story ----------------------------------------------------------------------------


def test_the_story(stack: Stack, newcomer: Person) -> None:
    """Sign in with the temporary password, choose another, land on the home page, leave."""
    browser = Browser(stack)
    answer = browser.sign_in(newcomer.login, newcomer.password)
    assert (answer.status, answer.location) == (303, "/es/password")
    first = browser.cookie
    assert first is not None and browser.get("password").status == 200
    assert not stack.admitted_by_gateway(first)  # a temporary password's session

    chosen = new_password()
    answer = browser.change_password(newcomer.password, chosen)
    assert (answer.status, answer.location) == (303, "/es/")
    second = browser.cookie
    assert second is not None and second != first
    home = browser.get()
    assert home.status == 200
    assert f"<h1>Hola, {newcomer.reviewer.name}</h1>" in home.text
    assert re.search(r"Tu sesión termina a las \d\d:\d\d\.", home.text)
    assert stack.admitted_by_gateway(second)

    answer = browser.post("sign-out")
    assert (answer.status, answer.location) == (303, "/es/sign-in")
    assert browser.cookie is None
    for token in (first, second):
        browser.cookie = token
        assert browser.get().location == "/es/sign-in?ended=1"
        assert not stack.admitted_by_gateway(token)

    row = newcomer.row()
    assert (row.must_change_password, row.credential_generation) == (False, 2)
    assert row.initial_password_expires_at is None and row.password_changed_at > row.created_at
    ended = [(s.kind, s.revoke_reason, s.credential_generation) for s in newcomer.sessions()]
    assert ended == [("password_change", "PASSWORD_CHANGED", 1), ("full", "SIGN_OUT", 2)]
    assert newcomer.events() == [
        ("sign_in.succeeded", "PASSWORD_CHANGE_SESSION"),
        ("password.changed", "PASSWORD_CHANGED"),
        ("session.revoked", "SIGN_OUT"),
    ]
    # The temporary password is worth nothing now; the chosen one is.
    assert Browser(stack).sign_in(newcomer.login, newcomer.password).status == 403
    assert Browser(stack).sign_in(newcomer.login, chosen).location == "/es/"


def test_the_expiries_of_a_new_session(stack: Stack, alice: Person) -> None:
    browser = _signed_in(stack, alice)
    [session] = alice.sessions()
    assert browser.cookie is not None and session.token_hash == token_hash(browser.cookie)
    assert (session.idle_expires_at - session.created_at).total_seconds() == 1800
    assert (session.absolute_expires_at - session.created_at).total_seconds() == 28800


def test_the_idle_expiry_is_never_past_the_absolute_one(
    console_engine: Engine, gateway_engine: Engine, alice: Person
) -> None:
    with serving_stack(
        console_engine, gateway_engine, console_session_absolute_seconds=300
    ) as stack:
        _signed_in(stack, alice)
    [session] = alice.sessions()
    assert session.idle_expires_at == session.absolute_expires_at


def test_a_sign_in_ends_the_session_of_the_cookie_it_came_with(
    stack: Stack, alice: Person, module_engine: Engine, tenant: Tenant
) -> None:
    """And never adopts it: also somebody else's session, in the same browser."""
    bob = Person(module_engine, tenant)
    browser = _signed_in(stack, bob)
    before = browser.cookie
    elsewhere = _signed_in(stack, bob)
    assert browser.sign_in(alice.login, alice.password).status == 303
    assert browser.cookie != before and browser.on_home()
    assert not stack.admitted_by_gateway(before)
    assert [s.revoke_reason for s in bob.sessions()] == ["ROTATED", None]
    assert elsewhere.on_home()


# --- identical answers (DR-07) ------------------------------------------------------------


def _masked(answer: Reply) -> tuple[int, list[tuple[str, str]], bytes]:
    """All of an answer but its correlation id and the clock of the server."""
    skipped = ("x-correlation-id", "date")
    return (
        answer.status,
        [(n, v) for n, v in answer.headers if n.lower() not in skipped],
        answer.body,
    )


def _prepare(person: Person, case: str) -> tuple[str, str]:
    """(login, password) of an attempt that fails for the reason `case`."""
    if case == "UNKNOWN_LOGIN":
        return f"nobody-{secrets.token_hex(4)}", person.password
    if case == "WRONG_PASSWORD":
        return person.login, new_password()
    if case == "ACCOUNT_DISABLED":
        person.update("status = 'disabled'")
    elif case == "TEMPORARY_EXPIRED":
        person.update(
            "must_change_password = true, initial_password_expires_at = clock_timestamp()"
        )
    elif case == "HARD_STOPPED":
        person.set_failures(100)
    elif case == "MALFORMED":
        return person.login, "short"
    return person.login, person.password


CASES = [
    "UNKNOWN_LOGIN",
    "WRONG_PASSWORD",
    "ACCOUNT_DISABLED",
    "TEMPORARY_EXPIRED",
    "HARD_STOPPED",
    "MALFORMED",
]


def test_every_failed_sign_in_is_the_same_answer(
    stack: Stack, module_engine: Engine, tenant: Tenant
) -> None:
    answers = {}
    for case in CASES:
        login, password = _prepare(Person(module_engine, tenant), case)
        answers[case] = _masked(Browser(stack).sign_in(login, password))
        recorded = scalar(
            module_engine,
            "SELECT event_type || ' ' || reason_code FROM console.security_events "
            "ORDER BY id DESC LIMIT 1",
        )
        assert recorded == f"sign_in.failed {case}"
    assert answers["UNKNOWN_LOGIN"][0] == 403
    for case in CASES:
        assert answers[case] == answers["UNKNOWN_LOGIN"], case
    opened = (
        "SELECT count(*) FROM console.sessions s JOIN console.accounts a ON a.id = s.account_id "
        "WHERE a.tenant_id = :t"
    )
    assert scalar(module_engine, opened, t=tenant.tenant_id) == 0


def test_a_wait_is_the_same_answer_for_a_name_without_an_account(
    stack: Stack, alice: Person
) -> None:
    unknown = f"nobody-{secrets.token_hex(4)}"
    answers = []
    for login in (alice.login, unknown):
        for _ in range(5):
            assert Browser(stack).sign_in(login, new_password()).status == 403
        answers.append(_masked(Browser(stack).sign_in(login, alice.password)))
    assert answers[0] == answers[1] and answers[0][0] == 429


# --- the throttle's rows ------------------------------------------------------------------


def _counter(admin: Engine, kind: str, key: str) -> tuple[int, int | None]:
    """(failures, length of the wait in seconds)."""
    with admin.connect() as connection:
        row = connection.execute(
            text(
                "SELECT consecutive_failures AS n, "
                "round(extract(epoch FROM blocked_until - updated_at)) AS wait "
                "FROM console.sign_in_throttle WHERE kind = :kind AND key_hash = :key"
            ),
            {"kind": kind, "key": key},
        ).one()
    return row.n, None if row.wait is None else int(row.wait)


def _end_waits(admin: Engine) -> None:
    as_admin(
        admin,
        "UPDATE console.sign_in_throttle SET blocked_until = clock_timestamp() "
        "WHERE blocked_until IS NOT NULL",
    )


@pytest.mark.parametrize("known", [True, False])
def test_the_waits_double_up_to_15_minutes(
    stack: Stack, alice: Person, module_engine: Engine, known: bool
) -> None:
    unknown = f"nobody-{secrets.token_hex(4)}"
    login = alice.login if known else unknown
    key = (
        account_throttle_key(login)
        if known
        else unknown_login_throttle_key(stack.service_token, login)
    )
    for failures, wait in (
        (1, None),
        (2, None),
        (3, None),
        (4, None),
        (5, 60),
        (6, 120),
        (7, 240),
        (8, 480),
        (9, 900),
        (10, 900),
    ):
        _end_waits(module_engine)
        assert Browser(stack).sign_in(login, new_password()).status == 403
        assert _counter(module_engine, "account", key) == (failures, wait)
    assert Browser(stack).sign_in(login, new_password()).status == 429
    assert _counter(module_engine, "account", key) == (10, 900)  # a blocked one is not counted


def test_a_good_sign_in_clears_the_account_and_not_the_source(
    stack: Stack, alice: Person, module_engine: Engine
) -> None:
    for _ in range(4):
        Browser(stack).sign_in(alice.login, new_password())
    _signed_in(stack, alice)
    assert alice.failures() == 0
    assert _counter(module_engine, "source", source_throttle_key("127.0.0.1")) == (4, None)


def test_the_source_counter(stack: Stack, alice: Person, module_engine: Engine) -> None:
    """30 in 15 minutes, starting again after 15 quiet ones, and never above 99. The address
    is the connection's, whatever a header says."""
    key = source_throttle_key("127.0.0.1")

    def set_to(failures: int, age: str) -> None:
        as_admin(
            module_engine,
            "INSERT INTO console.sign_in_throttle (kind, key_hash, consecutive_failures, "
            "updated_at) VALUES ('source', :k, :n, clock_timestamp() - CAST(:age AS interval)) "
            "ON CONFLICT (kind, key_hash) DO UPDATE SET consecutive_failures = :n, "
            "blocked_until = NULL, updated_at = clock_timestamp() - CAST(:age AS interval)",
            k=key,
            n=failures,
            age=age,
        )

    def fail() -> int:
        login = f"nobody-{secrets.token_hex(4)}"
        headers = {"X-Forwarded-For": "198.51.100.9", "Forwarded": "for=198.51.100.9"}
        return Browser(stack).sign_in(login, new_password(), **headers).status

    for before, age, after in (
        (28, "14 minutes", (29, None)),
        (29, "14 minutes", (30, 60)),
        (33, "0 seconds", (34, 900)),
        (99, "0 seconds", (99, 900)),  # so that the purge may delete the row one day
        (99, "16 minutes", (1, None)),
    ):
        set_to(before, age)
        assert fail() == 403
        assert _counter(module_engine, "source", key) == after
    set_to(29, "0 seconds")
    fail()
    assert Browser(stack).sign_in(alice.login, alice.password).status == 429  # the right one


def test_only_a_wrong_password_of_an_account_reaches_100(
    stack: Stack, alice: Person, module_engine: Engine
) -> None:
    unknown = f"nobody-{secrets.token_hex(4)}"
    bucket = unknown_login_throttle_key(stack.service_token, unknown)
    as_admin(
        module_engine,
        "INSERT INTO console.sign_in_throttle (kind, key_hash, consecutive_failures) "
        "VALUES ('account', :k, 99)",
        k=bucket,
    )
    Browser(stack).sign_in(unknown, new_password())
    assert _counter(module_engine, "account", bucket) == (99, 900)
    alice.set_failures(99)
    Browser(stack).sign_in(alice.login, new_password())
    assert alice.failures() == 100
    _end_waits(module_engine)
    assert Browser(stack).sign_in(alice.login, alice.password).status == 403  # for good
    assert alice.events()[-1] == ("sign_in.failed", "HARD_STOPPED")
    assert alice.failures() == 100
    # Only `reset` lifts it.
    assert Browser(stack).sign_in(alice.login, alice.reset()).location == "/es/password"


def test_made_up_names_cannot_fill_the_table(stack: Stack, module_engine: Engine) -> None:
    for _ in range(3):
        for number in range(8):
            Browser(stack).sign_in(f"nobody-{number}", new_password())
    rows = scalar(
        module_engine, "SELECT count(*) FROM console.sign_in_throttle WHERE kind = 'account'"
    )
    assert rows <= 8


def test_an_old_hash_is_renewed_after_the_sign_in(stack: Stack, alice: Person) -> None:
    old = argon2.PasswordHasher(time_cost=2, memory_cost=65536, parallelism=4)
    as_admin(
        alice.admin,
        "UPDATE console.accounts SET password_hash = :h WHERE login_name = :l",
        h=old.hash(alice.password),
        l=alice.login,
    )
    _signed_in(stack, alice)
    assert alice.row().password_hash.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    _signed_in(stack, alice)


# --- sessions that are over, in both services ---------------------------------------------


def _expired_idle(person: Person, token: str) -> None:
    expire(person.admin, token, "idle_expires_at")


def _expired_absolute(person: Person, token: str) -> None:
    expire(person.admin, token, "absolute_expires_at")


def _reset(person: Person, _token: str) -> None:
    person.reset()


def _disabled_account(person: Person, _token: str) -> None:
    person.update("status = 'disabled'")


def _disabled_reviewer(person: Person, _token: str) -> None:
    as_admin(
        person.admin,
        "UPDATE reviewer_principals SET status = 'disabled' WHERE id = :r",
        r=person.reviewer.principal_id,
    )


def _must_change(person: Person, _token: str) -> None:
    person.update("must_change_password = true")


@pytest.mark.parametrize(
    "end",
    [
        _expired_idle,
        _expired_absolute,
        _reset,
        _disabled_account,
        _disabled_reviewer,
        _must_change,
    ],
)
def test_a_session_that_is_over_is_over_in_both_services(
    stack: Stack, alice: Person, end: Callable[[Person, str], None]
) -> None:
    browser = _signed_in(stack, alice)
    token = browser.cookie
    assert token is not None and browser.on_home() and stack.admitted_by_gateway(token)
    end(alice, token)
    assert not stack.admitted_by_gateway(token)
    answer = browser.get()
    assert (answer.status, answer.location) == (303, "/es/sign-in?ended=1")
    assert browser.cookie is None  # cleared
    assert CATALOGUE["es"].session_ended in browser.get("sign-in?ended=1").text


def test_a_temporary_passwords_session_reaches_nothing_else(stack: Stack, newcomer: Person) -> None:
    """The force-change bypass: every page for full sessions and every gateway route."""
    browser = Browser(stack)
    browser.sign_in(newcomer.login, newcomer.password)
    token = browser.cookie
    assert token is not None
    for method, path in SESSION_ROUTES:
        form = {"next": path, "csrf_token": csrf_token(token)}
        answer = browser.send(method, path, form)
        assert (answer.status, answer.location) == (303, path[:3] + "/password"), path
    routes = [route for route in router.routes if isinstance(route, APIRoute)]
    assert len(routes) == len(router.routes)
    asked = {(method, route.path) for route in routes for method in route.methods}
    decisions = {("POST", f"{GATEWAY_APPROVAL}/{verb}") for verb in ("approve", "reject")}
    assert {("GET", GATEWAY_SESSION), ("GET", GATEWAY_APPROVAL)} | decisions <= asked
    # A body the decision routes accept: only the session is wrong.
    decision = json.dumps({"request_id": str(uuid.uuid4()), "args_fingerprint": "0" * 64})
    for method, template in sorted(asked):
        headers = {"Authorization": f"Bearer {stack.service_token}", "X-Console-Session": token}
        body = None
        if method == "POST":
            headers["Content-Type"] = "application/json"
            body = decision
        path = template.replace("{approval_id}", str(uuid.uuid4()))
        assert "{" not in path
        answer = request(stack.gateway, method, path, headers, body)
        assert answer.status == 401 and '"code":"SESSION_INVALID"' in answer.text, (method, path)
    assert browser.cookie == token  # still good for the password page
    assert browser.get("password").status == 200


# --- the current password of a change is throttled (TASK-043) -----------------------------


def test_guessing_the_current_password_leads_to_the_accounts_wait(
    stack: Stack, alice: Person, module_engine: Engine
) -> None:
    browser = _signed_in(stack, alice)
    for _ in range(5):
        assert browser.change_password(new_password(), new_password()).status == 422
    for current in (alice.password, new_password()):
        answer = browser.change_password(current, new_password())
        assert answer.status == 429 and CATALOGUE["es"].sign_in_wait in answer.text
    # One counter for both pages, and only the account's.
    assert Browser(stack).sign_in(alice.login, alice.password).status == 429
    assert alice.failures() == 5
    kinds = "SELECT string_agg(DISTINCT kind, ',') FROM console.sign_in_throttle"
    assert scalar(module_engine, kinds) == "account"
    assert alice.events()[1:] == [
        *[("password.refused", "WRONG_PASSWORD")] * 5,
        *[("password.refused", "ACCOUNT_WAIT")] * 2,
        ("sign_in.throttled", "ACCOUNT_WAIT"),
    ]
    # The session goes on, and after the wait the right password clears the counter.
    assert browser.on_home()
    as_admin(
        module_engine,
        "UPDATE console.sign_in_throttle SET blocked_until = clock_timestamp()",
    )
    assert browser.change_password(alice.password, new_password()).location == "/es/"
    assert alice.failures() == 0


def test_the_hard_stop_holds_for_a_signed_in_person(stack: Stack, alice: Person) -> None:
    browser = _signed_in(stack, alice)
    alice.set_failures(99)
    assert browser.change_password(new_password(), new_password()).status == 422
    assert alice.failures() == 100
    alice.set_failures(100)  # its last wait is over
    stored = alice.row().password_hash
    assert browser.change_password(alice.password, new_password()).status == 429
    assert alice.events()[-1] == ("password.refused", "HARD_STOPPED")
    assert alice.row().password_hash == stored and alice.row().credential_generation == 1


# --- the idle expiry ----------------------------------------------------------------------


def _set_idle(admin: Engine, token: str, seconds_left: int) -> None:
    as_admin(
        admin,
        "UPDATE console.sessions SET idle_expires_at = clock_timestamp() "
        "+ make_interval(secs => CAST(:s AS double precision)) WHERE token_hash = :h",
        s=seconds_left,
        h=token_hash(token),
    )


def _left(admin: Engine, token: str) -> float:
    return float(
        scalar(
            admin,
            "SELECT extract(epoch FROM idle_expires_at - clock_timestamp()) "
            "FROM console.sessions WHERE token_hash = :h",
            h=token_hash(token),
        )
    )


def test_the_idle_expiry_moves_at_most_once_a_minute(
    stack: Stack, alice: Person, module_engine: Engine
) -> None:
    browser = _signed_in(stack, alice)
    token = browser.cookie
    assert token is not None
    _set_idle(module_engine, token, 1770)
    browser.get()
    assert _left(module_engine, token) < 1770  # less than a minute since the last time
    _set_idle(module_engine, token, 900)
    browser.send("GET", "/healthz")
    browser.post("theme", {"theme": "dark", "next": "/es/"})
    browser.get("sign-in")
    assert _left(module_engine, token) < 900
    assert browser.post("session/extend", {"next": "/es/"}).location == "/es/"
    assert 1700 < _left(module_engine, token) <= 1800
    # Never past the absolute expiry.
    as_admin(
        module_engine,
        "UPDATE console.sessions SET idle_expires_at = clock_timestamp() + interval '100 s', "
        "absolute_expires_at = clock_timestamp() + interval '200 s' WHERE token_hash = :h",
        h=token_hash(token),
    )
    browser.get()
    assert 100 < _left(module_engine, token) <= 200


# --- the gateway's route ------------------------------------------------------------------


def test_who_the_gateway_says_is_signed_in(
    stack: Stack, alice: Person, module_engine: Engine, tenant: Tenant
) -> None:
    token = _signed_in(stack, alice).cookie
    answer = stack.ask_gateway(token)
    assert answer.status == 200
    expected = (
        f'{{"tenant":{{"slug":"{tenant.slug}","name":"{tenant.slug}"}},'
        f'"reviewer":{{"name":"{alice.reviewer.name}"}},"tools":["refund.create"]}}'
    )
    assert answer.text == expected
    # A permission that goes away is gone from the next answer.
    as_admin(
        module_engine,
        "DELETE FROM reviewer_tool_permissions WHERE reviewer_id = :r",
        r=alice.reviewer.principal_id,
    )
    assert '"tools":[]' in stack.ask_gateway(token).text


def test_the_credential_matrix_of_the_gateway(
    stack: Stack, alice: Person, module_engine: Engine, tenant: Tenant
) -> None:
    """T34: each credential opens its own routes and no other."""
    token = _signed_in(stack, alice).cookie
    assert token is not None
    agent, reviewer = api_key(module_engine, tenant.agent), api_key(module_engine, alice.reviewer)

    def status(path: str, *values: tuple[str, str]) -> int:
        return request(stack.gateway, "GET", path, dict(values)).status

    session = ("X-Console-Session", token)
    service = ("Authorization", f"Bearer {stack.service_token}")
    for key in (agent, reviewer):
        assert status(GATEWAY_SESSION, ("Authorization", f"Bearer {key}"), session) == 401
        assert status("/v1/whoami", ("Authorization", f"Bearer {key}")) == 200
        # A session token beside an API key changes nothing.
        assert status("/v1/whoami", ("Authorization", f"Bearer {key}"), session) == 200
    for path in ("/v1/whoami", "/v1/approvals"):
        assert status(path, service) == 401
        assert status(path, service, session) == 401
        assert status(path, session) == 401
        assert status(path, ("Authorization", f"Bearer {token}")) == 401
    assert status(GATEWAY_SESSION, session) == 401
    assert status(GATEWAY_SESSION, service) == 401
    assert status(GATEWAY_SESSION, service, session) == 200


def test_the_reviewer_is_looked_up_in_the_accounts_tenant(
    stack: Stack, alice: Person, module_engine: Engine, tenant: Tenant
) -> None:
    other = make_tenant(module_engine)
    make_reviewer(module_engine, other, alice.reviewer.name)  # the same name elsewhere
    answer = stack.ask_gateway(_signed_in(stack, alice).cookie)
    assert f'"slug":"{tenant.slug}"' in answer.text and other.slug not in answer.text


# --- nothing typed, no token, no hash (DR-07) ---------------------------------------------


def _dump(admin: Engine, table: str) -> list[str]:
    with admin.connect() as connection:
        rows = connection.execute(text(f"SELECT CAST(t AS text) FROM {table} t"))  # noqa: S608
        return [str(row) for row in rows.scalars()]


def test_the_marker_sweep(
    stack: Stack, module_engine: Engine, tenant: Tenant, console_engine: Engine
) -> None:
    """Markers for the login and for every password, through success, failure, a wait, a
    password change and a sign-out: in no log of either service and in no row, but for the
    account's own `login_name`."""
    mark = secrets.token_hex(6)
    login = f"agsentinel-login-{mark}"
    unknown = f"agsentinel-unknown-{mark}"
    person = Person(module_engine, tenant, temporary=True, login=login)
    wrong, chosen, refused = (f"AGSENTINEL-{n}-{mark}-{mark}" for n in ("wrong", "new", "bad"))

    browser = Browser(stack)
    browser.sign_in(login, wrong)
    browser.sign_in(unknown, wrong)
    browser.sign_in(wrong, login)  # typed into the wrong fields
    browser.sign_in(login, person.password)
    tokens = [browser.cookie]
    browser.change_password(wrong, chosen)
    browser.change_password(person.password, "AGSENTINEL")
    browser.post("password", {"current": person.password, "new": chosen, "confirm": refused})
    browser.change_password(person.password, chosen)
    tokens.append(browser.cookie)
    assert browser.on_home()
    for token in tokens:
        assert token is not None
        stack.ask_gateway(token)
    browser.post("sign-out")
    for _ in range(6):
        status = Browser(stack).sign_in(login, wrong).status
    assert status == 429

    hidden = [wrong, chosen, refused, "AGSENTINEL", person.password, unknown, stack.service_token]
    for token in tokens:
        assert token is not None
        hidden += [token, csrf_token(token)]
    hashes = [token_hash(token) for token in tokens if token is not None]
    hashes += [account_throttle_key(login), person.row().password_hash]

    logs = stack.logs.everything()
    assert "access method=POST route=/{lang}/sign-in status=403" in logs  # it was captured
    assert "console session refused: GENERATION" in logs  # the first session, after the change
    for text_ in (*hidden, *hashes, login, person.reviewer.name):
        assert text_ not in logs

    tables = [
        "console.accounts",
        "console.sessions",
        "console.sign_in_throttle",
        "console.security_events",
        "audit_events",
    ]
    with module_engine.connect() as connection:
        found = connection.execute(
            text("SELECT 'console.' || tablename FROM pg_tables WHERE schemaname = 'console'")
        ).scalars()
        assert set(found) == set(tables[:-1])  # a new table must join the sweep
    for table in tables:
        rows = _dump(module_engine, table)
        assert rows, table
        for row in rows:
            assert not any(secret in row for secret in hidden), table
            if table != "console.accounts":
                assert login not in row, table
    holders = [row for row in _dump(module_engine, "console.accounts") if login in row]
    assert len(holders) == 1 and holders[0].count(login) == 1
    events = " ".join(_dump(module_engine, "console.security_events"))
    assert not any(secret in events for secret in hashes)
