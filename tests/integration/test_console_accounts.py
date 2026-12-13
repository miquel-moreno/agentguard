"""Integration (owner-run): the account CLI, its concurrency, the purge, and the account events
beside the request events (TASK-041; ADR-004 §6; Amendment 1 DR-02, DR-07, DR-12).

The commands run as the operator runs them: `main` with the owner's engine, which drops to
`agentguard_console_admin` or `agentguard_console_purge`.
"""

import asyncio
import json
import secrets
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from pydantic import SecretStr
from sqlalchemy import Engine, text

from agentguard.cli import accounts as cli
from agentguard.cli import audit as audit_cli
from agentguard.config import Settings
from agentguard.console.passwords import Passwords
from agentguard.console.store import ConsoleStore
from agentguard.db import build_console_engine
from agentguard.domain.accounts import account_throttle_key
from agentguard.domain.actions import ActionState
from agentguard.persistence.accounts import (
    CreateResult,
    DisableResult,
    PurgeCounts,
    ResetResult,
    create_account,
    disable_account,
    purge,
    reset_account,
)
from tests.integration.invariants import assert_global_invariants
from tests.integration.revocation_support import (
    as_admin,
    assert_valid_chain,
    audit_count,
    pending_approval,
    scalar,
    succeeded,
    wait_for_row_lock_waiters,
)
from tests.integration.services import Tenant, login_url, make_reviewer, make_tenant

pytestmark = pytest.mark.integration

OPERATOR = "ops.alice"
RESULT_TIMEOUT = 20


class Account:
    """One reviewer of one fresh tenant, with a login name of their own."""

    def __init__(self, admin: Engine, tenant: Tenant) -> None:
        self.admin = admin
        self.tenant = tenant
        self.reviewer = f"reviewer-{uuid.uuid4().hex[:8]}"
        self.reviewer_id = make_reviewer(admin, tenant, self.reviewer).principal_id
        self.login = f"login-{uuid.uuid4().hex[:12]}"

    def argv(self, command: str) -> list[str]:
        found = [command, "--tenant", self.tenant.slug, "--login", self.login]
        found += ["--operator", OPERATOR]
        return [*found, "--reviewer", self.reviewer] if command == "create" else found

    def row(self) -> Any:
        with self.admin.connect() as connection:
            return connection.execute(
                text("SELECT * FROM console.accounts WHERE login_name = :l"), {"l": self.login}
            ).one()

    def events(self) -> list[Any]:
        with self.admin.connect() as connection:
            return list(
                connection.execute(
                    text(
                        "SELECT event_type, actor_type, actor_id, correlation_id, payload "
                        "FROM audit_events WHERE tenant_id = :t "
                        "AND event_type LIKE 'console_account.%' "
                        "AND payload->>'reviewer_id' = :r ORDER BY id"
                    ),
                    {"t": self.tenant.tenant_id, "r": str(self.reviewer_id)},
                ).all()
            )

    def add_session(self, generation: int = 1) -> uuid.UUID:
        session = uuid.uuid4()
        as_admin(
            self.admin,
            "INSERT INTO console.sessions (id, account_id, token_hash, kind, "
            "credential_generation, idle_expires_at, absolute_expires_at) "
            "SELECT :s, id, :token, 'full', :g, clock_timestamp() + interval '30 minutes', "
            "clock_timestamp() + interval '8 hours' FROM console.accounts WHERE login_name = :l",
            s=session,
            token=secrets.token_hex(32),
            g=generation,
            l=self.login,
        )
        return session

    def revocation(self, session: uuid.UUID) -> tuple[bool, str | None]:
        with self.admin.connect() as connection:
            row = connection.execute(
                text(
                    "SELECT revoked_at IS NOT NULL, revoke_reason FROM console.sessions "
                    "WHERE id = :s"
                ),
                {"s": session},
            ).one()
        return bool(row[0]), row[1]


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    return make_tenant(module_engine, total_minor=50_000)


@pytest.fixture
def account(module_engine: Engine, tenant: Tenant) -> Account:
    return Account(module_engine, tenant)


def _run(
    admin: Engine, argv: list[str], capsys: pytest.CaptureFixture[str], expected: int = 0
) -> str:
    capsys.readouterr()
    assert cli.main(argv, engine=admin) == expected
    return capsys.readouterr().out


# --- create, disable, reset ---------------------------------------------------------------


def test_create_end_to_end(
    module_engine: Engine, account: Account, capsys: pytest.CaptureFixture[str]
) -> None:
    password = _run(module_engine, account.argv("create"), capsys).strip()
    row = account.row()
    assert Passwords().verify(row.password_hash, password) is True
    assert password not in repr(row)
    assert (row.tenant_id, row.reviewer_id) == (account.tenant.tenant_id, account.reviewer_id)
    assert (row.status, row.must_change_password, row.credential_generation) == ("active", True, 1)
    lifetime = row.initial_password_expires_at - row.created_at  # both by the database clock
    assert abs(lifetime.total_seconds() - 24 * 3600) < 5
    [event] = account.events()
    assert (event.event_type, event.actor_type, event.actor_id, event.correlation_id) == (
        "console_account.created",
        "operator-cli",
        OPERATOR,
        None,
    )
    assert event.payload == {"account_id": str(row.id), "reviewer_id": str(account.reviewer_id)}


def test_create_refuses_what_it_must_and_writes_nothing(
    module_engine: Engine, account: Account, capsys: pytest.CaptureFixture[str]
) -> None:
    _run(module_engine, account.argv("create"), capsys)
    same_login = Account(module_engine, make_tenant(module_engine))  # another tenant
    same_login.login = account.login
    unknown = Account(module_engine, account.tenant)
    unknown.reviewer = "reviewer-nobody"
    no_tenant = [w if w != account.tenant.slug else "no-such" for w in account.argv("create")]
    disabled = Account(module_engine, account.tenant)
    as_admin(
        module_engine,
        "UPDATE reviewer_principals SET status = 'disabled' WHERE id = :r",
        r=disabled.reviewer_id,
    )
    before = audit_count(module_engine)
    second = Account(module_engine, account.tenant)
    second.reviewer = account.reviewer
    for argv, message in (
        (second.argv("create"), CreateResult.REVIEWER_HAS_ACCOUNT),
        (same_login.argv("create"), CreateResult.LOGIN_TAKEN),
        (unknown.argv("create"), CreateResult.UNKNOWN_REVIEWER),
        (disabled.argv("create"), CreateResult.UNKNOWN_REVIEWER),
        (no_tenant, CreateResult.UNKNOWN_REVIEWER),
    ):
        capsys.readouterr()
        assert cli.main(argv, engine=module_engine) == 2
        captured = capsys.readouterr()
        assert (captured.out, captured.err) == ("", cli.CREATE_REFUSALS[message] + "\n")
    assert audit_count(module_engine) == before


def test_reset_end_to_end(
    module_engine: Engine, account: Account, capsys: pytest.CaptureFixture[str]
) -> None:
    first = _run(module_engine, account.argv("create"), capsys).strip()
    live, ended = account.add_session(), account.add_session()
    as_admin(
        module_engine,
        "UPDATE console.sessions SET revoked_at = clock_timestamp(), revoke_reason = 'SIGN_OUT' "
        "WHERE id = :s",
        s=ended,
    )
    as_admin(  # the account changed its password before, and is hard-stopped now
        module_engine,
        "UPDATE console.accounts SET must_change_password = false, "
        "initial_password_expires_at = NULL WHERE login_name = :l",
        l=account.login,
    )
    other = secrets.token_hex(32)
    for key in (account_throttle_key(account.login), other):
        as_admin(
            module_engine,
            "INSERT INTO console.sign_in_throttle (kind, key_hash, consecutive_failures) "
            "VALUES ('account', :k, 100)",
            k=key,
        )
    second = _run(module_engine, account.argv("reset"), capsys).strip()
    row = account.row()
    assert second != first
    assert Passwords().verify(row.password_hash, second) is True
    assert Passwords().verify(row.password_hash, first) is False
    assert (row.status, row.must_change_password, row.credential_generation) == ("active", True, 2)
    assert row.initial_password_expires_at > row.password_changed_at > row.created_at
    assert account.revocation(live) == (True, "ACCOUNT_RESET")
    assert account.revocation(ended) == (True, "SIGN_OUT")  # an ended one keeps its reason
    remaining = "SELECT count(*) FROM console.sign_in_throttle WHERE key_hash = :k"
    assert scalar(module_engine, remaining, k=account_throttle_key(account.login)) == 0
    assert scalar(module_engine, remaining, k=other) == 1  # somebody else's
    assert [e.event_type for e in account.events()] == [
        "console_account.created",
        "console_account.reset",
    ]


def test_disable_then_reset_never_revives_a_session(
    module_engine: Engine, account: Account, capsys: pytest.CaptureFixture[str]
) -> None:
    _run(module_engine, account.argv("create"), capsys)
    neighbour = Account(module_engine, account.tenant)
    _run(module_engine, neighbour.argv("create"), capsys)
    session, untouched = account.add_session(), neighbour.add_session()

    assert _run(module_engine, account.argv("disable"), capsys) == ""
    row = account.row()
    assert (row.status, row.credential_generation) == ("disabled", 2)
    assert account.revocation(session) == (True, "ACCOUNT_DISABLED")
    assert neighbour.revocation(untouched) == (False, None)

    _run(module_engine, account.argv("disable"), capsys)  # a no-op: no event, no change
    assert account.row() == row
    assert len(account.events()) == 2

    _run(module_engine, account.argv("reset"), capsys)
    row = account.row()
    assert (row.status, row.credential_generation) == ("active", 3)
    assert account.revocation(session) == (True, "ACCOUNT_DISABLED")
    stale = "SELECT count(*) FROM console.sessions s JOIN console.accounts a ON a.id = s.account_id"
    stale += " WHERE a.login_name = :l AND s.credential_generation = a.credential_generation"
    assert scalar(module_engine, stale, l=account.login) == 0


def test_an_account_of_another_tenant_is_unknown(
    module_engine: Engine, account: Account, capsys: pytest.CaptureFixture[str]
) -> None:
    _run(module_engine, account.argv("create"), capsys)
    before = account.row()
    stranger = make_tenant(module_engine)
    for command in ("disable", "reset"):
        argv = [w if w != account.tenant.slug else stranger.slug for w in account.argv(command)]
        capsys.readouterr()
        assert cli.main(argv, engine=module_engine) == 2
        captured = capsys.readouterr()
        assert (captured.out, captured.err) == ("", cli.UNKNOWN_ACCOUNT_MESSAGE + "\n")
    assert account.row() == before


# --- concurrency --------------------------------------------------------------------------


def _both_behind_the_row_lock(
    admin: Engine, account: Account, first: Any, second: Any
) -> tuple[Any, Any]:
    """Run two commands that both wait for the account row, then let them go."""
    with ThreadPoolExecutor(2) as pool:
        with admin.begin() as holder:
            holder.execute(
                text("SELECT id FROM console.accounts WHERE login_name = :l FOR UPDATE"),
                {"l": account.login},
            )
            futures = [pool.submit(first), pool.submit(second)]
            wait_for_row_lock_waiters(admin, 2)
            assert not any(future.done() for future in futures)
        results = [future.result(timeout=RESULT_TIMEOUT) for future in futures]
    return results[0], results[1]


def _reset(admin: Engine, account: Account, password: str) -> ResetResult:
    return reset_account(
        admin,
        tenant_slug=account.tenant.slug,
        login_name=account.login,
        password_hash=Passwords().hash(password),
        operator=OPERATOR,
    )


def _disable(admin: Engine, account: Account) -> DisableResult:
    return disable_account(
        admin, tenant_slug=account.tenant.slug, login_name=account.login, operator=OPERATOR
    )


def test_two_resets_at_once_serialize(
    module_engine: Engine, account: Account, capsys: pytest.CaptureFixture[str]
) -> None:
    _run(module_engine, account.argv("create"), capsys)
    session = account.add_session()
    passwords = [secrets.token_urlsafe(18) for _ in range(2)]
    outcomes = _both_behind_the_row_lock(
        module_engine,
        account,
        lambda: _reset(module_engine, account, passwords[0]),
        lambda: _reset(module_engine, account, passwords[1]),
    )
    assert outcomes == (ResetResult.RESET, ResetResult.RESET)
    row = account.row()
    assert row.credential_generation == 3  # +2
    # Exactly one password works: the last one's.
    assert [Passwords().verify(row.password_hash, p) for p in passwords].count(True) == 1
    assert account.revocation(session) == (True, "ACCOUNT_RESET")
    kinds = [event.event_type for event in account.events()]
    assert kinds == ["console_account.created", *["console_account.reset"] * 2]


def test_disable_against_reset_ends_in_the_last_ones_state(
    module_engine: Engine, account: Account, capsys: pytest.CaptureFixture[str]
) -> None:
    _run(module_engine, account.argv("create"), capsys)
    session = account.add_session()
    outcomes = _both_behind_the_row_lock(
        module_engine,
        account,
        lambda: _disable(module_engine, account),
        lambda: _reset(module_engine, account, secrets.token_urlsafe(18)),
    )
    assert outcomes == (DisableResult.DISABLED, ResetResult.RESET)
    row = account.row()
    assert row.credential_generation == 3
    last = account.events()[-1].event_type
    expected = {"console_account.disabled": "disabled", "console_account.reset": "active"}
    assert row.status == expected[last]
    assert len(account.events()) == 3
    assert account.revocation(session)[0] is True


def test_concurrent_creates_make_one_account(module_engine: Engine, tenant: Tenant) -> None:
    for _ in range(5):
        one, two = Account(module_engine, tenant), Account(module_engine, tenant)

        def create(reviewer: str, login: str) -> CreateResult:
            return create_account(
                module_engine,
                tenant_slug=tenant.slug,
                reviewer_name=reviewer,
                login_name=login,
                password_hash="not-a-hash",  # noqa: S106 - nothing verifies it
                operator=OPERATOR,
            )

        with ThreadPoolExecutor(2) as pool:
            same_reviewer = [
                pool.submit(create, one.reviewer, login) for login in (one.login, f"{one.login}-b")
            ]
            found = {future.result(timeout=RESULT_TIMEOUT) for future in same_reviewer}
        assert found == {CreateResult.CREATED, CreateResult.REVIEWER_HAS_ACCOUNT}
        three = Account(module_engine, tenant)
        with ThreadPoolExecutor(2) as pool:
            same_login = [
                pool.submit(create, reviewer, two.login)
                for reviewer in (two.reviewer, three.reviewer)
            ]
            found = {future.result(timeout=RESULT_TIMEOUT) for future in same_login}
        assert found == {CreateResult.CREATED, CreateResult.LOGIN_TAKEN}


def test_a_lock_timeout_is_exit_1_and_changes_nothing(
    module_engine: Engine, account: Account, capsys: pytest.CaptureFixture[str]
) -> None:
    _run(module_engine, account.argv("create"), capsys)
    before = account.row()
    with module_engine.begin() as holder:
        holder.execute(
            text("SELECT id FROM console.accounts WHERE login_name = :l FOR UPDATE"),
            {"l": account.login},
        )
        assert cli.main(account.argv("reset"), engine=module_engine) == 1
        captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", cli.LOCKED_MESSAGE + "\n")
    assert account.row() == before
    assert len(account.events()) == 1


# --- the purge ----------------------------------------------------------------------------


def _old_session(account: Account, *, idle: str, revoked: str | None = None) -> uuid.UUID:
    """A session created 30 days ago; `idle` and `revoked` are offsets from now."""
    session = uuid.uuid4()
    as_admin(
        account.admin,
        "INSERT INTO console.sessions (id, account_id, token_hash, kind, credential_generation, "
        "created_at, idle_expires_at, absolute_expires_at, revoked_at, revoke_reason) "
        "SELECT :s, id, :token, 'full', 1, now() - interval '30 days', "
        "now() + CAST(:idle AS interval), now() + interval '1 day', "
        "now() + CAST(:revoked AS interval), CAST(:reason AS text) "
        "FROM console.accounts WHERE login_name = :l",
        reason=None if revoked is None else "SIGN_OUT",
        s=session,
        token=secrets.token_hex(32),
        idle=idle,
        revoked=revoked,
        l=account.login,
    )
    return session


def _throttle_row(
    admin: Engine, *, updated: str, failures: int, blocked: str | None = None, kind: str = "account"
) -> str:
    key = secrets.token_hex(32)
    as_admin(
        admin,
        "INSERT INTO console.sign_in_throttle (kind, key_hash, consecutive_failures, "
        "blocked_until, updated_at) VALUES (:kind, :k, :n, now() + CAST(:blocked AS interval), "
        "now() + CAST(:updated AS interval))",
        kind=kind,
        k=key,
        n=failures,
        blocked=blocked,
        updated=updated,
    )
    return key


def test_the_purge_keeps_to_its_retention(
    module_engine: Engine, account: Account, capsys: pytest.CaptureFixture[str]
) -> None:
    _run(module_engine, account.argv("create"), capsys)
    as_admin(
        module_engine,
        "DELETE FROM console.sessions",
        "DELETE FROM console.sign_in_throttle",
    )
    old_sessions = {
        _old_session(account, idle="-7 days -1 minute"),  # expired
        _old_session(account, idle="1 hour", revoked="-7 days -1 minute"),  # revoked
        _old_session(account, idle="-8 days", revoked="-9 days"),
    }
    kept_sessions = {
        _old_session(account, idle="-7 days 1 minute"),
        _old_session(account, idle="1 hour", revoked="-7 days 1 minute"),
        _old_session(account, idle="1 hour"),  # live
    }
    old_rows = {
        _throttle_row(module_engine, updated="-24 hours -1 minute", failures=1),
        _throttle_row(module_engine, updated="-30 days", failures=99),
        _throttle_row(module_engine, updated="-30 days", failures=3, kind="source"),
        _throttle_row(module_engine, updated="-2 days", failures=9, blocked="-1 minute"),
    }
    kept_rows = {
        _throttle_row(module_engine, updated="-24 hours 1 minute", failures=1),
        _throttle_row(module_engine, updated="-2 days", failures=9, blocked="1 minute"),
        _throttle_row(module_engine, updated="-365 days", failures=100),  # hard stop
        _throttle_row(module_engine, updated="-365 days", failures=250),
    }

    def stored() -> tuple[set[uuid.UUID], set[str]]:
        with module_engine.connect() as connection:
            sessions = connection.execute(text("SELECT id FROM console.sessions")).scalars()
            rows = connection.execute(text("SELECT key_hash FROM console.sign_in_throttle"))
            return set(sessions), set(rows.scalars())

    everything = (old_sessions | kept_sessions, old_rows | kept_rows)
    before = audit_count(module_engine)
    counts = {"sessions": 3, "throttle": 4}
    out = _run(module_engine, ["purge", "--dry-run"], capsys)
    assert json.loads(out) == {**counts, "dry_run": True}
    assert stored() == everything  # nothing deleted
    out = _run(module_engine, ["purge"], capsys)
    assert json.loads(out) == {**counts, "dry_run": False}
    assert stored() == (kept_sessions, kept_rows)
    assert purge(module_engine, dry_run=False) == PurgeCounts(sessions=0, throttle=0)
    assert audit_count(module_engine) == before
    assert account.row().login_name == account.login  # accounts are never purged


# --- account events beside request events (DR-12) -----------------------------------------


def test_account_events_never_belong_to_a_request(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    account: Account,
    capsys: pytest.CaptureFixture[str],
) -> None:
    tenant = account.tenant
    _run(module_engine, account.argv("create"), capsys)
    done = succeeded(gateway_engine, executor_engine, tenant)
    _run(module_engine, account.argv("reset"), capsys)
    waiting = pending_approval(gateway_engine, tenant)
    _run(module_engine, account.argv("disable"), capsys)
    assert len(account.events()) == 3

    # The verifier, the evidence check, the SQL oracle and the payload sweep.
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)
    assert_valid_chain(module_engine, tenant, done.id, ActionState.SUCCEEDED)
    assert_valid_chain(module_engine, tenant, waiting.id, ActionState.PENDING_APPROVAL)
    for request in (done.id, waiting.id):
        capsys.readouterr()
        argv = ["trace", "--tenant", tenant.slug, "--request", str(request)]
        assert audit_cli.main(argv, engine=module_engine) == audit_cli.EXIT_OK
        out = capsys.readouterr().out
        assert "action.requested" in out
        assert "console_account" not in out


# --- the console's database login ---------------------------------------------------------


def test_the_readiness_check_as_console_app(
    console_engine: Engine, module_database_url: str
) -> None:
    assert asyncio.run(ConsoleStore(console_engine).reachable()) is True
    wrong = SecretStr(secrets.token_urlsafe(32))
    url = SecretStr(login_url(module_database_url, "console_app", wrong))
    engine = build_console_engine(Settings(console_database_url=url))
    try:
        assert asyncio.run(ConsoleStore(engine).reachable()) is False
    finally:
        engine.dispose()
