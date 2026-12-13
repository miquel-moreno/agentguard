"""`POST /{lang}/sign-in` (TASK-042; ADR-004 §6, Amendment 1 DR-02 and DR-07), against a store
in memory (`fakes.MemoryDatabase`). What the statements themselves do, in parallel and against
PostgreSQL, is in `tests/integration/test_console_sessions.py` and `test_console_races.py`.
"""

import asyncio
import re
import secrets
import threading
from collections.abc import Callable
from datetime import timedelta
from urllib.parse import urlencode

import pytest

from agentguard.console.catalogue import CATALOGUE
from agentguard.console.session import token_hash
from agentguard.console.store import StoreUnavailableError
from agentguard.domain.accounts import AccountStatus, SessionKind
from tests.support import capture_all_logs
from tests.unit.console.fakes import CountingHasher, MemoryDatabase, made_up_password
from tests.unit.console.support import (
    FORM,
    LANGUAGES,
    ORIGIN,
    Answer,
    acall,
    call,
    console,
    post_form,
)

LOGIN = "alice.console"
PASSWORD = made_up_password()
WRONG = made_up_password()


class Stage:
    """A console with one account, and what its collaborators saw."""

    def __init__(self) -> None:
        self.database = MemoryDatabase()
        self.hasher = CountingHasher()
        self.account = self.database.add(LOGIN, PASSWORD)
        self.app = console(database=self.database, hasher=self.hasher)

    def sign_in(
        self,
        password: str = PASSWORD,
        login: str = LOGIN,
        *,
        target: str = "",
        language: str = "es",
        cookie: str | None = None,
        peer: str = "203.0.113.7",
    ) -> Answer:
        headers = [("origin", ORIGIN)] + ([] if cookie is None else [("cookie", cookie)])
        form = [("login", login), ("password", password), ("next", target or f"/{language}/")]
        return post_form(self.app, f"/{language}/sign-in", form, headers, peer=peer)


@pytest.fixture
def stage() -> Stage:
    return Stage()


def _token(answer: Answer) -> str:
    match = re.fullmatch(
        r"ag_console=([A-Za-z0-9_-]{43}); Path=/; HttpOnly; SameSite=Strict",
        answer.one("set-cookie"),
    )
    assert match is not None
    return match[1]


# --- success ------------------------------------------------------------------------------


@pytest.mark.parametrize("language", LANGUAGES)
def test_a_good_password_opens_a_full_session(stage: Stage, language: str) -> None:
    answer = stage.sign_in(language=language)
    assert (answer.status, answer.one("location"), answer.body) == (303, f"/{language}/", b"")
    [session] = stage.database.sessions
    assert session.token_hash == token_hash(_token(answer))  # the hash is what is stored
    assert session.kind is SessionKind.FULL
    assert session.idle_expires_at == stage.database.now + timedelta(seconds=1800)
    assert session.absolute_expires_at == stage.database.now + timedelta(seconds=28800)
    [event] = stage.database.events
    assert (event.event_type, event.reason_code) == ("sign_in.succeeded", "FULL_SESSION")
    assert stage.hasher.calls == ["verify"]


def test_a_temporary_password_leads_to_the_password_page(stage: Stage) -> None:
    stage.account.must_change = True
    stage.account.temporary_expires_at = stage.database.now + timedelta(seconds=1)
    answer = stage.sign_in(target="/es/")
    assert answer.one("location") == "/es/password"  # whatever `next` says
    assert stage.database.sessions[0].kind is SessionKind.PASSWORD_CHANGE
    assert stage.database.events[0].reason_code == "PASSWORD_CHANGE_SESSION"


def test_two_sign_ins_never_share_a_token(stage: Stage) -> None:
    assert _token(stage.sign_in()) != _token(stage.sign_in())
    assert [s.revoked for s in stage.database.sessions] == [None, None]  # two browsers


def test_a_presented_token_is_ended_and_never_adopted(stage: Stage) -> None:
    """No session fixation, also with a duplicated cookie."""
    old, session = stage.database.open_session(stage.account)
    planted = secrets.token_urlsafe(32)  # nobody's
    answer = stage.sign_in(cookie=f"ag_console={planted}; ag_console={old}")
    new = _token(answer)  # exactly one `Set-Cookie`: the gate does not clear over it
    assert new not in (old, planted)
    assert session.revoked == "ROTATED"
    assert [s.revoked for s in stage.database.sessions] == ["ROTATED", None]


NEXT = [
    ("/en/", "/en/"),
    ("/es/password", "/es/password"),
    ("/es/sign-in", "/es/"),
    ("/", "/es/"),
    ("/healthz", "/es/"),
    ("//evil.example", "/es/"),
    ("https://evil.example/", "/es/"),
    ("/\\evil.example", "/es/"),
    ("/es/?x=1", "/es/"),
    ("/es/approvals", "/es/approvals"),
    ("/es/requests", "/es/"),  # planned
    ("/es/session/extend", "/es/"),  # a POST row
]


@pytest.mark.parametrize(("target", "expected"), NEXT)
def test_next_is_a_page_for_people_who_signed_in(stage: Stage, target: str, expected: str) -> None:
    assert stage.sign_in(target=target).one("location") == expected


def test_the_hash_is_renewed_only_if_our_parameters_changed(stage: Stage) -> None:
    stage.sign_in()
    assert "replace_hash" not in stage.database.calls
    old = CountingHasher.encoded(PASSWORD.encode(), time_cost=2)
    stage.account.password_hash = old
    stage.hasher.calls.clear()
    assert stage.sign_in().status == 303
    assert stage.hasher.calls == ["verify", "hash"]
    assert stage.account.password_hash == CountingHasher.encoded(PASSWORD.encode())


def test_a_failed_renewal_does_not_undo_the_sign_in(
    stage: Stage, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def unavailable(*_args: object) -> None:
        raise StoreUnavailableError

    stage.account.password_hash = CountingHasher.encoded(PASSWORD.encode(), time_cost=2)
    monkeypatch.setattr(stage.database, "replace_hash", unavailable)
    assert stage.sign_in().status == 303


# --- identical answers (DR-07) ------------------------------------------------------------


def _unknown(stage: Stage) -> Answer:
    return stage.sign_in(login="nobody.here")


def _wrong(stage: Stage) -> Answer:
    return stage.sign_in(WRONG)


def _disabled(stage: Stage) -> Answer:
    stage.account.status = AccountStatus.DISABLED
    return stage.sign_in()


def _expired_temporary(stage: Stage) -> Answer:
    stage.account.must_change = True
    stage.account.temporary_expires_at = stage.database.now
    return stage.sign_in()


def _hard_stopped(stage: Stage) -> Answer:
    for _ in range(100):
        stage.sign_in(WRONG, peer=secrets.token_hex(4))
        stage.database.wait(901)
    assert max(c.failures for c in stage.database.counters.values()) == 100
    stage.hasher.calls.clear()
    return stage.sign_in()  # the right password


def _reset_meanwhile(stage: Stage) -> Answer:
    """Another generation between the check and the sign-in."""
    look_up = stage.database.look_up

    async def then_reset(*args: object) -> object:
        found = await look_up(*args)  # type: ignore[arg-type]
        stage.account.generation += 1
        return found

    stage.database.look_up = then_reset  # type: ignore[method-assign, assignment]
    return stage.sign_in()


def _malformed_login(stage: Stage) -> Answer:
    return stage.sign_in(login="Not A Login")


def _short_password(stage: Stage) -> Answer:
    return stage.sign_in("short")


def _long_password(stage: Stage) -> Answer:
    return stage.sign_in(WRONG * 17)


def _password_of_many_bytes(stage: Stage) -> Answer:
    return stage.sign_in("\U0001f600" * 129)


FAILURES: dict[str, tuple[Callable[[Stage], Answer], str]] = {
    "unknown": (_unknown, "UNKNOWN_LOGIN"),
    "wrong": (_wrong, "WRONG_PASSWORD"),
    "disabled": (_disabled, "ACCOUNT_DISABLED"),
    "expired temporary": (_expired_temporary, "TEMPORARY_EXPIRED"),
    "hard-stopped": (_hard_stopped, "HARD_STOPPED"),
    "reset meanwhile": (_reset_meanwhile, "CREDENTIALS_CHANGED"),
    "malformed login": (_malformed_login, "MALFORMED"),
    "short password": (_short_password, "MALFORMED"),
    "long password": (_long_password, "MALFORMED"),
    "many bytes": (_password_of_many_bytes, "MALFORMED"),
}


def _masked(answer: Answer) -> tuple[int, list[tuple[str, str]], bytes]:
    """The whole answer, without its correlation id."""
    reference = answer.one("x-correlation-id")
    assert reference.encode() not in answer.body
    return answer.status, [h for h in answer.headers if h[1] != reference], answer.body


def test_every_failure_is_the_same_answer_byte_by_byte() -> None:
    answers = {name: _masked(fail(Stage())) for name, (fail, _) in FAILURES.items()}
    assert answers["unknown"][0] == 403
    for name, answer in answers.items():
        assert answer == answers["unknown"], name


@pytest.mark.parametrize("name", FAILURES)
def test_every_failure_does_one_verification_and_one_write(stage: Stage, name: str) -> None:
    fail, reason = FAILURES[name]
    answer = fail(stage)
    assert stage.hasher.calls == ["verify"]
    assert stage.database.calls[-1] == "record_failure"
    last = stage.database.events[-1]
    assert (last.event_type, last.reason_code) == ("sign_in.failed", reason)
    known = reason not in ("UNKNOWN_LOGIN", "MALFORMED")
    assert last.account_id == (stage.account.account_id if known else None)
    assert answer.all("set-cookie") == [] and answer.all("location") == []
    assert stage.database.sessions == []


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_failure_page(stage: Stage, language: str) -> None:
    html = stage.sign_in(WRONG, language=language).text
    assert CATALOGUE[language].sign_in_failed in html
    assert 'role="alert"' in html
    for typed in (LOGIN, WRONG):
        assert typed not in html  # the form comes back empty


def test_a_failure_leaves_an_open_session_alone(stage: Stage) -> None:
    token, session = stage.database.open_session(stage.account)
    assert stage.sign_in(WRONG, cookie=f"ag_console={token}").all("set-cookie") == []
    assert session.revoked is None


# --- the throttle -------------------------------------------------------------------------


def _is_wait(answer: Answer, language: str = "es") -> bool:
    assert answer.status in (303, 403, 429)
    assert (answer.status == 429) == (CATALOGUE[language].sign_in_wait in answer.text)
    return answer.status == 429


@pytest.mark.parametrize("login", [LOGIN, "nobody.here"])
def test_the_waits_after_five_failures(stage: Stage, login: str) -> None:
    """The same for a name with an account and for one without: 1 minute, doubling to 15."""
    for _ in range(5):
        assert not _is_wait(stage.sign_in(WRONG, login))
    for minutes in (1, 2, 4, 8, 15, 15):
        assert _is_wait(stage.sign_in(WRONG, login))
        stage.database.wait(minutes * 60 - 1)
        assert _is_wait(stage.sign_in(WRONG, login))
        stage.database.wait(1)
        assert not _is_wait(stage.sign_in(WRONG, login))


def test_a_request_during_a_wait_is_not_counted_but_is_hashed(stage: Stage) -> None:
    for _ in range(5):
        stage.sign_in(WRONG)
    stage.hasher.calls.clear()
    answers = {_masked(stage.sign_in(login=LOGIN))[2] for _ in range(20)}  # the right password
    assert len(answers) == 1 and stage.hasher.calls == ["verify"] * 20
    [account] = [c for (kind, _), c in stage.database.counters.items() if kind == "account"]
    assert account.failures == 5
    assert {e.reason_code for e in stage.database.events[5:]} == {"ACCOUNT_WAIT"}
    assert stage.database.sessions == []


def test_success_resets_the_account_and_never_the_source(stage: Stage) -> None:
    for _ in range(4):
        stage.sign_in(WRONG)
    assert stage.sign_in().status == 303
    by_kind = {kind: c.failures for (kind, _), c in stage.database.counters.items()}
    assert by_kind == {"account": 0, "source": 4}
    for _ in range(5):
        assert not _is_wait(stage.sign_in(WRONG))


def test_thirty_failures_from_one_address(stage: Stage) -> None:
    for number in range(30):
        assert not _is_wait(stage.sign_in(WRONG, f"nobody-{number}"))
    assert _is_wait(stage.sign_in())  # the right password, from that address
    assert stage.database.events[-1].reason_code == "SOURCE_WAIT"
    assert stage.sign_in(peer="198.51.100.9").status == 303  # from another one
    stage.database.wait(901)
    assert stage.sign_in().status == 303


def test_the_address_is_the_peers_and_never_a_headers(stage: Stage) -> None:
    form = [("login", LOGIN), ("password", WRONG), ("next", "/es/")]
    for number in range(3):
        claimed = [("x-forwarded-for", f"198.51.100.{number}"), ("forwarded", f"for={number}")]
        post_form(stage.app, "/es/sign-in", form, [("origin", ORIGIN), *claimed])
    [source] = [c for (kind, _), c in stage.database.counters.items() if kind == "source"]
    assert source.failures == 3


def test_only_a_checked_password_of_an_account_can_reach_the_hard_stop(stage: Stage) -> None:
    def failures_after(login: str, *, disabled: bool) -> int:
        stage.account.status = AccountStatus.DISABLED if disabled else AccountStatus.ACTIVE
        stage.database.counters.clear()
        for _ in range(120):
            stage.sign_in(WRONG, login, peer=secrets.token_hex(4))
            stage.database.wait(901)
        rows = stage.database.counters.items()
        return max(c.failures for (kind, _), c in rows if kind == "account")

    assert failures_after("nobody.here", disabled=False) == 99
    assert failures_after(LOGIN, disabled=True) == 99
    assert failures_after(LOGIN, disabled=False) == 100


def test_malformed_input_never_counts_for_a_name(stage: Stage) -> None:
    for _ in range(10):
        stage.sign_in("short")
        stage.sign_in(login="Not A Login")
    assert [kind for kind, _ in stage.database.counters] == ["source"]
    assert "look_up" not in stage.database.calls


# --- the hashing gate ---------------------------------------------------------------------


def test_a_full_gate_is_the_503_page_and_records_nothing(stage: Stage) -> None:
    """2 hashes run, 8 wait, and the eleventh sign-in gets the busy page."""
    release = threading.Event()

    class Slow(CountingHasher):
        def verify(self, hash: str, password: bytes) -> bool:
            assert release.wait(20)
            return super().verify(hash, password)

    app = console(database=stage.database, hasher=Slow())
    body = urlencode([("login", LOGIN), ("password", PASSWORD), ("next", "/es/")]).encode()
    headers = [("origin", ORIGIN), ("content-type", FORM)]

    async def scenario() -> list[Answer]:
        tasks = [
            asyncio.create_task(acall(app, "POST", "/es/sign-in", headers, body)) for _ in range(11)
        ]
        done, _ = await asyncio.wait(tasks, timeout=4, return_when=asyncio.FIRST_COMPLETED)
        assert len(done) == 1
        release.set()
        return await asyncio.gather(*tasks)

    answers = asyncio.run(scenario())
    assert sorted(a.status for a in answers) == [303] * 10 + [503]
    [busy] = [a for a in answers if a.status == 503]
    assert CATALOGUE["es"].errors[503].title in busy.text
    assert len(stage.database.sessions) == len(stage.database.events) == 10
    assert all(c.failures == 0 for c in stage.database.counters.values())


# --- the form, errors and logs ------------------------------------------------------------


@pytest.mark.parametrize(
    "form",
    [
        [("login", LOGIN), ("password", PASSWORD)],  # `next` is missing
        [("login", LOGIN), ("password", PASSWORD), ("next", "/es/"), ("extra", "1")],
        [("login", LOGIN), ("login", LOGIN), ("password", PASSWORD), ("next", "/es/")],
        [("login", LOGIN), ("password", PASSWORD), ("next", "/es/"), ("csrf_token", "x")],
        [],
    ],
)
def test_only_the_declared_fields(stage: Stage, form: list[tuple[str, str]]) -> None:
    assert post_form(stage.app, "/es/sign-in", form).status == 400
    assert stage.database.calls == stage.hasher.calls == []


def test_the_exact_origin_is_needed(stage: Stage) -> None:
    form = [("login", LOGIN), ("password", PASSWORD), ("next", "/es/")]
    for headers in ([], [("origin", "null")], [("origin", "http://127.0.0.1:8003")]):
        assert post_form(stage.app, "/es/sign-in", form, headers).status == 403
    assert stage.database.calls == []


def test_a_database_error_is_the_503_page(stage: Stage) -> None:
    stage.database.error = StoreUnavailableError()
    answer = stage.sign_in()
    assert answer.status == 503 and answer.all("set-cookie") == []


def test_nothing_typed_and_no_token_is_logged_or_recorded(stage: Stage) -> None:
    markers = ("marker-login", f"marker-{secrets.token_hex(8)}")
    stage.database.add(markers[0], markers[1])
    with capture_all_logs() as logs:
        good = stage.sign_in(markers[1], markers[0])
        for password, login in ((markers[1], LOGIN), (WRONG, markers[0]), ("x", markers[1])):
            stage.sign_in(password, login)
    token = _token(good)
    for secret in (*markers, WRONG, token, token_hash(token)):
        assert logs.containing(secret) == []
        assert secret not in repr(stage.database.events)


def test_the_sign_in_page_says_that_a_session_ended_only_when_asked(stage: Stage) -> None:
    for language in LANGUAGES:
        ended = CATALOGUE[language].session_ended
        assert ended in call(stage.app, "GET", f"/{language}/sign-in?ended=1").text
        for query in ("", "?ended=0", "?ended=1&ended=1", "?ended=%3Cb%3E", "?reason=REVOKED"):
            html = call(stage.app, "GET", f"/{language}/sign-in{query}").text
            assert ended not in html and "REVOKED" not in html and "<b>" not in html
