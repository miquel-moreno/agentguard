"""The pages that need a session: admission, idle extension, the password change, sign-out and
the home page (TASK-042; ADR-004 §6, §7, §8). The store and the gateway are fakes."""

import re
import secrets
import uuid
from collections.abc import Callable
from datetime import timedelta

import pytest

from agentguard.console.catalogue import CATALOGUE
from agentguard.console.gateway import SESSION_ENDED, GatewayUnavailableError
from agentguard.console.session import SessionView, csrf_token, token_hash
from agentguard.console.store import ChangeOutcome, PasswordCheck, StoreUnavailableError
from agentguard.domain.accounts import (
    ACCOUNT_FAILURE_LIMIT,
    FIRST_WAIT_SECONDS,
    HARD_STOP_FAILURES,
    AccountStatus,
    SessionKind,
    account_throttle_key,
)
from tests.support import capture_all_logs
from tests.unit.console.fakes import (
    APPROVAL_ID,
    Counter,
    CountingHasher,
    FakeGateway,
    FakeSession,
    MemoryDatabase,
    gateway_session,
    made_up_password,
)
from tests.unit.console.support import (
    LANGUAGES,
    ORIGIN,
    Answer,
    call,
    console,
    post_form,
    session_headers,
)

LOGIN = "alice.console"
PASSWORD = made_up_password()
NEW = made_up_password()
WRONG = made_up_password()
CLEARED = "ag_console=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict"


class Browser:
    """A browser with a live session of the one account."""

    def __init__(self, kind: SessionKind = SessionKind.FULL) -> None:
        self.database = MemoryDatabase()
        self.hasher = CountingHasher()
        self.gateway = FakeGateway()
        self.account = self.database.add(
            LOGIN, PASSWORD, must_change=kind is SessionKind.PASSWORD_CHANGE
        )
        self.app = console(database=self.database, gateway=self.gateway, hasher=self.hasher)
        self.token, self.session = self.database.open_session(self.account, kind)

    def get(self, path: str, method: str = "GET") -> Answer:
        return call(self.app, method, path, [("cookie", f"ag_console={self.token}")])

    def post(self, path: str, *fields: tuple[str, str], csrf: str | None = "") -> Answer:
        """`csrf=""` is the right form token, None is none."""
        token = csrf_token(self.token) if csrf == "" else csrf
        form = [*fields, *([] if token is None else [("csrf_token", token)])]
        return post_form(self.app, path, form, session_headers(self.token))

    def change(self, current: str = PASSWORD, new: str = NEW, confirm: str = "") -> Answer:
        return self.post(
            "/es/password", ("current", current), ("new", new), ("confirm", confirm or new)
        )


@pytest.fixture
def alice() -> Browser:
    return Browser()


@pytest.fixture
def newcomer() -> Browser:
    """Signed in with a temporary password."""
    return Browser(SessionKind.PASSWORD_CHANGE)


FULL_ROUTES = [
    ("GET", "/{}/"),
    ("GET", "/{}/approvals"),
    ("GET", f"/{{}}/approvals/{APPROVAL_ID}"),
    ("POST", "/{}/session/extend"),
]
ANY_ROUTES = [("GET", "/{}/password"), ("POST", "/{}/password")]


def _request(browser: Browser, method: str, path: str) -> Answer:
    if method == "GET":
        return browser.get(path)
    fields = {"extend": ("next",), "password": ("current", "new", "confirm"), "sign-out": ()}
    return browser.post(path, *((name, "x") for name in fields[path.rsplit("/", 1)[1]]))


# --- admission ----------------------------------------------------------------------------


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize(("method", "path"), [*FULL_ROUTES, *ANY_ROUTES])
def test_without_a_session_every_page_leads_to_the_sign_in_page(
    alice: Browser, method: str, path: str, language: str
) -> None:
    target = f"/{language}/sign-in"
    for cookie, expected, cleared in (
        (None, target, []),  # a first visit is not told that something ended
        ("ag_console=short", target, [CLEARED]),
        (f"ag_console={secrets.token_urlsafe(32)}", f"{target}?ended=1", [CLEARED]),
        (f"ag_console={alice.token}; ag_console={alice.token}", target, [CLEARED]),
    ):
        headers = [("origin", ORIGIN)] + ([] if cookie is None else [("cookie", cookie)])
        answer = call(alice.app, method, path.format(language), headers)
        assert (answer.status, answer.one("location")) == (303, expected), cookie
        assert answer.all("set-cookie") == cleared
        assert answer.body == b""


def _revoked(browser: Browser) -> None:
    browser.session.revoked = "ACCOUNT_RESET"


def _idle(browser: Browser) -> None:
    browser.database.wait(1800)


def _absolute(browser: Browser) -> None:
    browser.session.idle_expires_at = browser.session.absolute_expires_at
    browser.database.wait(28800)


def _other_generation(browser: Browser) -> None:
    browser.account.generation += 1


def _disabled(browser: Browser) -> None:
    browser.account.status = AccountStatus.DISABLED


@pytest.mark.parametrize("end", [_revoked, _idle, _absolute, _other_generation, _disabled])
@pytest.mark.parametrize(("method", "path"), [*FULL_ROUTES, *ANY_ROUTES])
def test_an_ended_session_says_so_and_never_why(
    alice: Browser, method: str, path: str, end: Callable[[Browser], None]
) -> None:
    end(alice)
    answer = _request(alice, method, path.format("en"))
    assert (answer.status, answer.one("location")) == (303, "/en/sign-in?ended=1")
    assert answer.one("set-cookie") == CLEARED
    assert alice.database.extended == [] and alice.gateway.tokens == []


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize(("method", "path"), FULL_ROUTES)
def test_a_temporary_passwords_session_only_reaches_the_password_page(
    newcomer: Browser, method: str, path: str, language: str
) -> None:
    answer = _request(newcomer, method, path.format(language))
    assert (answer.status, answer.one("location")) == (303, f"/{language}/password")
    assert answer.all("set-cookie") == []  # the session goes on
    assert newcomer.gateway.tokens == [] and newcomer.database.extended == []


def test_a_full_session_of_an_account_that_must_change_is_refused(alice: Browser) -> None:
    alice.account.must_change = True
    assert alice.get("/es/").one("location") == "/es/sign-in?ended=1"


# --- the idle expiry ----------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/es/", "/es/password"])
def test_a_page_moves_the_idle_expiry_at_most_once_a_minute(alice: Browser, path: str) -> None:
    before = alice.session.idle_expires_at
    alice.database.wait(59)
    assert alice.get(path).status == 200
    assert alice.session.idle_expires_at == before
    alice.database.wait(1)
    alice.get(path)
    assert alice.session.idle_expires_at == before + timedelta(seconds=60)


def test_the_idle_expiry_never_passes_the_absolute_one(alice: Browser) -> None:
    for _ in range(40):
        alice.database.wait(1000)
        if alice.get("/es/").status != 200:
            break
        assert alice.session.idle_expires_at <= alice.session.absolute_expires_at
    assert alice.database.now >= alice.session.absolute_expires_at
    assert alice.get("/es/").one("location") == "/es/sign-in?ended=1"


def test_what_does_not_move_it(alice: Browser) -> None:
    alice.database.wait(600)
    asset = alice.app.static_files.url("tokens.css")
    for path in (asset, "/healthz", "/readyz", "/", "/es/sign-in", "/es/no-such-page"):
        alice.get(path)
    alice.post("/es/theme", ("theme", "dark"), ("next", "/es/"))
    alice.get("/es/", "HEAD")  # nobody presses HEAD
    alice.get("/es/password", "HEAD")
    for csrf in (None, "wrong"):  # a forged form is nobody's activity
        assert alice.post("/es/session/extend", ("next", "/es/"), csrf=csrf).status == 403
        assert alice.post("/es/password", csrf=csrf).status == 403
    assert alice.database.extended == []


def test_stay_signed_in(alice: Browser) -> None:
    alice.database.wait(600)
    before = alice.session.idle_expires_at
    answer = alice.post("/en/session/extend", ("next", "/en/password"))
    assert (answer.status, answer.one("location")) == (303, "/en/password")
    assert alice.session.idle_expires_at == before + timedelta(seconds=600)
    for target in ("", "//evil.example", "/en/sign-in", "/healthz"):
        answer = alice.post("/en/session/extend", ("next", target))
        assert answer.one("location") == "/en/"


# --- the form token -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "fields"),
    [
        ("/es/sign-out", ()),
        ("/es/session/extend", ("next",)),
        ("/es/password", ("current", "new", "confirm")),
        ("/es/theme", ("theme", "next")),
    ],
)
def test_every_post_with_a_session_needs_its_token(
    alice: Browser, path: str, fields: tuple[str, ...]
) -> None:
    form = [(name, "x") for name in fields]
    other = csrf_token(secrets.token_urlsafe(32))
    pages = set()
    for csrf in (None, "", alice.token, other, csrf_token(alice.token)[:-1]):
        token = "x" if csrf == "" else csrf
        answer = alice.post(path, *form, csrf=token)
        assert answer.status == 403 and answer.all("set-cookie") == []
        pages.add(answer.text.replace(answer.one("x-correlation-id"), ""))
    assert len(pages) == 1  # a missing one and a wrong one are the same
    # With the token but another origin: refused first.
    good = [*form, ("csrf_token", csrf_token(alice.token))]
    headers = [("origin", "http://127.0.0.1:8003"), ("cookie", f"ag_console={alice.token}")]
    assert post_form(alice.app, path, good, headers).status == 403
    assert alice.session.revoked is None and alice.hasher.calls == []


@pytest.mark.parametrize("path", ["/es/", "/es/password", "/es/sign-in", "/es/no-such-page"])
def test_every_form_of_a_page_with_a_session_carries_the_token(alice: Browser, path: str) -> None:
    html = alice.get(path).text
    forms = re.findall(r"<form.*?</form>", html, re.DOTALL)
    assert forms
    expected = f'name="csrf_token" value="{csrf_token(alice.token)}"'
    for form in forms:
        # The sign-in form opens another session: there is nothing to bind it to.
        assert (expected in form) == ('action="/es/sign-in"' not in form)
    assert alice.token not in html
    assert "csrf_token" not in call(alice.app, "GET", "/es/sign-in").text


def test_the_session_view_never_prints_its_token(alice: Browser) -> None:
    view = SessionView(
        token=alice.token,
        session_id=alice.session.session_id,
        account_id=alice.account.account_id,
        login_name=LOGIN,
        generation=1,
        kind=SessionKind.FULL,
        ends_at=alice.session.idle_expires_at,
        now=alice.session.idle_expires_at,
    )
    for secret in (alice.token, view.csrf_token, LOGIN):
        assert secret not in repr(view)


# --- the home page ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("language", "greeting", "ends", "role"),
    [
        ("es", "Hola, reviewer-alice", "a las 10:30.", "Persona revisora · Acme"),
        ("en", "Hello, reviewer-alice", "at 10:30.", "Reviewer · Acme"),
    ],
)
def test_the_home_page(alice: Browser, language: str, greeting: str, ends: str, role: str) -> None:
    html = alice.get(f"/{language}/").text
    assert f"<h1>{greeting}</h1>" in html
    assert ends in html  # 09:30 UTC, in Madrid
    assert role in html and '<span class="tenant">Acme</span>' in html
    strings = CATALOGUE[language]
    for text in (strings.demo_pill, strings.stay_signed_in, strings.sign_out, strings.menu):
        assert text in html
    assert strings.account_and_preferences.format(name="reviewer-alice") in html
    assert '<span class="avatar wide" aria-hidden="true">RA</span>' in html
    # The inbox is the only page in the navigation: History, Audit and Policies do not exist yet.
    main = rf'<nav[^>]* aria-label="{strings.review.main_navigation}">.*?</nav>'
    navigations = re.findall(main, html, re.DOTALL)
    assert len(navigations) == 2  # the header's, and the panel's for a narrow screen
    for navigation in navigations:
        assert re.findall(r'href="([^"]*)"', navigation) == [f"/{language}/approvals"]
        assert strings.review.inbox in navigation and "aria-current" not in navigation
    # "Change password" is in the account panel.
    panel = html.split("<details", 1)[1].split("</details>", 1)[0]
    assert re.search(rf'href="/{language}/password">{strings.change_password}</a>', panel)
    assert alice.gateway.tokens == [alice.token] * 2
    assert [name for name, _ in alice.gateway.calls] == ["session", "overview"]


def test_the_time_shown_is_the_one_after_the_extension(alice: Browser) -> None:
    alice.database.wait(600)
    assert "a las 10:40." in alice.get("/es/").text


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_gateways_names_are_only_text(alice: Browser, language: str) -> None:
    hostile = "<img src=x onerror=alert(1)>{name}\"'&"
    alice.gateway.answer = gateway_session(hostile, hostile)
    html = alice.get(f"/{language}/").text
    assert "<img src=x" not in html
    assert html.count("&lt;img src=x onerror=alert(1)&gt;{name}&#34;&#39;&amp;") == 5


@pytest.mark.parametrize("language", LANGUAGES)
def test_without_the_gateway_there_is_no_identity_at_all(alice: Browser, language: str) -> None:
    alice.gateway.answer = GatewayUnavailableError()
    answer = alice.get(f"/{language}/")
    assert answer.status == 503 and answer.all("set-cookie") == []
    assert CATALOGUE[language].errors[503].title in answer.text
    for known in ("reviewer-alice", "Acme", "acme", LOGIN, "<details"):
        assert known not in answer.text
    assert alice.session.revoked is None  # nothing is decided about the session


def test_the_gateways_refusal_ends_the_session(alice: Browser) -> None:
    """The reviewer was disabled: only the gateway can read that."""
    alice.gateway.answer = SESSION_ENDED
    answer = alice.get("/es/")
    assert (answer.status, answer.one("location")) == (303, "/es/sign-in?ended=1")
    assert answer.one("set-cookie") == CLEARED


def test_a_database_error_is_the_503_page(alice: Browser) -> None:
    alice.database.error = StoreUnavailableError()
    for method, path in (("GET", "/es/"), ("GET", "/es/password"), ("POST", "/es/sign-out")):
        answer = _request(alice, method, path)
        assert answer.status == 503 and answer.all("set-cookie") == [], path


# --- the password page --------------------------------------------------------------------


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_password_page(language: str) -> None:
    strings = CATALOGUE[language]
    for browser, temporary in ((Browser(), False), (Browser(SessionKind.PASSWORD_CHANGE), True)):
        html = browser.get(f"/{language}/password").text
        assert f"<h1>{strings.password_title}</h1>" in html
        assert (strings.password_lead_temporary in html) == temporary
        assert (strings.password_lead in html) == (not temporary)
        # Home is only for a full session; anybody may leave.
        assert (f'href="/{language}/"' in html) == (not temporary)
        assert f'action="/{language}/sign-out"' in html
        assert "15" in html and "128" in html and "{" not in html
        assert LOGIN not in html
        names = re.findall(r'<input id="(\w+)" name="\1" type="password"', html)
        assert names == ["current", "new", "confirm"]
        assert "aria-invalid" not in html
        assert browser.gateway.tokens == []


def test_changing_a_temporary_password(newcomer: Browser) -> None:
    newcomer.account.temporary_expires_at = newcomer.database.now + timedelta(hours=1)
    other, elsewhere = newcomer.database.open_session(newcomer.account)
    answer = newcomer.change()
    assert (answer.status, answer.one("location")) == (303, "/es/")
    new = answer.one("set-cookie").split(";")[0].removeprefix("ag_console=")
    assert new not in (newcomer.token, other)
    old, second, fresh = newcomer.database.sessions
    assert (old.revoked, elsewhere.revoked) == ("PASSWORD_CHANGED", "PASSWORD_CHANGED")
    assert second is elsewhere
    assert (fresh.revoked, fresh.kind, fresh.generation) == (None, SessionKind.FULL, 2)
    assert fresh.token_hash == token_hash(new)
    assert not newcomer.account.must_change and newcomer.account.temporary_expires_at is None
    assert newcomer.account.password_hash == CountingHasher.encoded(NEW.encode())
    assert newcomer.hasher.calls == ["verify", "hash"]
    assert [e.event_type for e in newcomer.database.events] == ["password.changed"]
    newcomer.token = new
    assert newcomer.get("/es/").status == 200


BAD_CHANGES = [
    ("CURRENT_IS_WRONG", "current", WRONG, NEW, NEW),
    ("CONFIRMATION_DIFFERS", "confirm", PASSWORD, NEW, NEW + "x"),
    ("SAME_AS_CURRENT", "new", PASSWORD, PASSWORD, PASSWORD),
    ("TOO_SHORT", "new", PASSWORD, NEW[:8], NEW[:8]),
    ("TOO_LONG", "new", PASSWORD, NEW * 8, NEW * 8),
    ("REPEATED_CHARACTER", "new", PASSWORD, "a" * 20, "a" * 20),
    ("COMMON", "new", PASSWORD, "password" * 2, "password" * 2),
    ("CONTAINS_LOGIN_NAME", "new", PASSWORD, f"x-{LOGIN}-12345", f"x-{LOGIN}-12345"),
]


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize(
    ("code", "field", "current", "new", "confirm"),
    BAD_CHANGES,
    ids=[change[0] for change in BAD_CHANGES],  # stable, and without the passwords
)
def test_a_refused_change_says_why_next_to_the_field(
    alice: Browser, language: str, code: str, field: str, current: str, new: str, confirm: str
) -> None:
    answer = alice.post(
        f"/{language}/password", ("current", current), ("new", new), ("confirm", confirm)
    )
    assert answer.status == 422 and answer.all("set-cookie") == []
    message = CATALOGUE[language].password_refusals[code]
    assert message in answer.text and answer.text.count('role="alert"') == 1
    invalid = re.findall(r'<input id="(\w+)"[^>]*aria-invalid="true"', answer.text)
    assert invalid == [field]
    for typed in (current, new, confirm):
        assert typed not in answer.text
    assert alice.hasher.calls == ["verify"]  # the current one, always; the new one, never
    assert alice.account.generation == 1 and alice.session.revoked is None
    refused = [("password.refused", "WRONG_PASSWORD")] if field == "current" else []
    assert _events(alice) == refused


def test_the_current_password_is_checked_first(alice: Browser) -> None:
    """A wrong current password learns nothing about the rules or the account."""
    text = alice.change(current=WRONG, new="short").text
    assert CATALOGUE["es"].password_refusals["CURRENT_IS_WRONG"] in text
    assert CATALOGUE["es"].password_refusals["TOO_SHORT"] not in text


def test_the_same_password_in_another_unicode_form_is_the_same(alice: Browser) -> None:
    rest = made_up_password()
    composed, decomposed = f"canción-{rest}", f"canción-{rest}"
    assert composed != decomposed
    alice.account.password_hash = CountingHasher.encoded(composed.encode())
    text = alice.change(current=decomposed, new=decomposed).text
    assert CATALOGUE["es"].password_refusals["SAME_AS_CURRENT"] in text


def test_a_change_that_lost_a_race_leads_to_the_sign_in_page(
    alice: Browser, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def refused(*_args: object) -> ChangeOutcome:
        return ChangeOutcome.SESSION_ENDED

    monkeypatch.setattr(alice.database, "change_password", refused)
    answer = alice.change()
    assert (answer.status, answer.one("location")) == (303, "/es/sign-in?ended=1")
    assert answer.one("set-cookie") == CLEARED


# --- the current password is throttled (TASK-043) -----------------------------------------


def _events(browser: Browser) -> list[tuple[str, str]]:
    return [(event.event_type, event.reason_code) for event in browser.database.events]


def _counter(browser: Browser) -> Counter:
    return browser.database.counters["account", account_throttle_key(LOGIN)]


def _wait_page(answer: Answer, language: str) -> str:
    """The page of a wait, without what differs in any two pages."""
    assert answer.status == 429 and answer.all("set-cookie") == []
    assert CATALOGUE[language].sign_in_wait in answer.text
    assert answer.text.count('role="alert"') == 1 and "aria-invalid" not in answer.text
    return answer.text


@pytest.mark.parametrize("kind", SessionKind)
def test_wrong_current_passwords_lead_to_a_wait(kind: SessionKind) -> None:
    browser = Browser(kind)
    for _ in range(ACCOUNT_FAILURE_LIMIT):
        assert browser.change(current=WRONG).status == 422
    # Now the right one is refused like the wrong one, and the real hash is not used.
    pages = {_wait_page(browser.change(current=typed), "es") for typed in (PASSWORD, WRONG)}
    assert len(pages) == 1
    assert "{" not in pages.pop()
    assert browser.hasher.calls == ["verify"] * (ACCOUNT_FAILURE_LIMIT + 2)  # the same work
    assert _events(browser) == [
        *[("password.refused", "WRONG_PASSWORD")] * ACCOUNT_FAILURE_LIMIT,
        *[("password.refused", "ACCOUNT_WAIT")] * 2,
    ]
    assert _counter(browser).failures == ACCOUNT_FAILURE_LIMIT  # a blocked one does not count
    assert [kind for kind, _ in browser.database.counters] == ["account"]  # never the source
    assert browser.account.generation == 1 and browser.session.revoked is None


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_words_of_a_wait_are_the_sign_in_pages(alice: Browser, language: str) -> None:
    for _ in range(ACCOUNT_FAILURE_LIMIT):
        alice.change(current=WRONG)
    fields = [("current", PASSWORD), ("new", NEW), ("confirm", NEW)]
    html = _wait_page(alice.post(f"/{language}/password", *fields), language)
    for typed in (PASSWORD, NEW):
        assert typed not in html


def test_after_the_wait_the_right_password_works_and_clears_the_counter(alice: Browser) -> None:
    for _ in range(ACCOUNT_FAILURE_LIMIT):
        alice.change(current=WRONG)
    alice.database.wait(FIRST_WAIT_SECONDS)
    assert alice.change().one("location") == "/es/"
    assert _counter(alice).failures == 0 and _counter(alice).blocked_until is None


def test_the_hard_stop_holds_for_the_password_page(alice: Browser) -> None:
    alice.database.counters["account", account_throttle_key(LOGIN)] = Counter(HARD_STOP_FAILURES)
    _wait_page(alice.change(), "es")  # no wait is running: only an operator ends it
    assert _events(alice) == [("password.refused", "HARD_STOPPED")]
    assert alice.account.password_hash == CountingHasher.encoded(PASSWORD.encode())


def test_wrong_current_passwords_reach_the_hard_stop(alice: Browser) -> None:
    alice.database.counters["account", account_throttle_key(LOGIN)] = Counter(
        HARD_STOP_FAILURES - 1
    )
    assert alice.change(current=WRONG).status == 422
    assert _counter(alice).failures == HARD_STOP_FAILURES
    alice.database.wait(1200)
    _wait_page(alice.change(), "es")


def test_the_counter_is_the_sign_in_pages_counter(alice: Browser) -> None:
    """Both pages ask for the same password, so a guess in one is a guess in the other."""
    for number in range(ACCOUNT_FAILURE_LIMIT):
        if number % 2:
            alice.change(current=WRONG)
        else:
            fields = [("login", LOGIN), ("password", WRONG), ("next", "/es/")]
            assert post_form(alice.app, "/es/sign-in", fields).status == 403
    _wait_page(alice.change(), "es")
    fields = [("login", LOGIN), ("password", PASSWORD), ("next", "/es/")]
    assert post_form(alice.app, "/es/sign-in", fields).status == 429


@pytest.mark.parametrize("late", [1, 2])
def test_a_right_password_beside_the_one_that_crossed_the_limit(
    alice: Browser, monkeypatch: pytest.MonkeyPatch, late: int
) -> None:
    """The limit is crossed while the password is hashed: after the first check (1), or after
    the second one and before the account's lock (2). Neither says that it was right."""
    check, seen = alice.database.password_check, []

    async def crossed(account_id: uuid.UUID, account_key: str) -> PasswordCheck | None:
        found = await check(account_id, account_key)
        seen.append(found)
        if len(seen) == late:
            until = alice.database.now + timedelta(seconds=60)
            alice.database.counters["account", account_key] = Counter(5, until)
        return found

    monkeypatch.setattr(alice.database, "password_check", crossed)
    _wait_page(alice.change(), "es")
    assert _events(alice) == [("password.refused", "ACCOUNT_WAIT")]
    assert alice.account.generation == 1


# --- sign-out -----------------------------------------------------------------------------


@pytest.mark.parametrize("kind", SessionKind)
def test_signing_out(kind: SessionKind) -> None:
    browser = Browser(kind)
    answer = browser.post("/en/sign-out")
    assert (answer.status, answer.one("location")) == (303, "/en/sign-in")
    assert answer.one("set-cookie") == CLEARED
    assert browser.session.revoked == "SIGN_OUT"
    [event] = browser.database.events
    assert (event.event_type, event.reason_code) == ("session.revoked", "SIGN_OUT")
    assert event.account_id == browser.account.account_id
    assert browser.get("/en/").one("location") == "/en/sign-in?ended=1"


def test_signing_out_without_a_session_only_clears_the_cookie(alice: Browser) -> None:
    alice.database.wait(1800)
    for headers in (session_headers(alice.token), [("origin", ORIGIN)]):
        answer = call(alice.app, "POST", "/es/sign-out", headers)  # no body either
        assert (answer.status, answer.one("location")) == (303, "/es/sign-in")
        assert answer.one("set-cookie") == CLEARED
    assert alice.database.events == []


def test_signing_out_ends_this_session_only(alice: Browser) -> None:
    elsewhere: FakeSession = alice.database.open_session(alice.account)[1]
    alice.post("/es/sign-out")
    assert elsewhere.revoked is None


# --- what is never logged -----------------------------------------------------------------


def test_no_token_password_or_name_in_the_logs(alice: Browser) -> None:
    with capture_all_logs() as logs:
        alice.get("/es/")
        alice.change(current=WRONG)
        alice.change()
        alice.get("/es/")  # with the old cookie
    secret = (alice.token, token_hash(alice.token), csrf_token(alice.token))
    assert logs.containing(*secret, PASSWORD, WRONG, NEW, LOGIN, "reviewer-alice") == []
    assert len(logs.containing("session refused: GENERATION")) == 1
