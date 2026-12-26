"""The overview, the inbox and the decision screen as pages, in both languages (TASK-043;
ADR-004 §8). The store and the gateway are fakes; what each text says is worked out in
`test_console_review.py`."""

import re
from datetime import timedelta
from html import escape
from html.parser import HTMLParser

import pytest

from agentguard.console.catalogue import CATALOGUE
from agentguard.console.catalogue_review import ReviewText
from agentguard.console.gateway import SESSION_ENDED, GatewayUnavailableError, Refused
from agentguard.console.static_files import STATIC_ROOT
from agentguard.domain.accounts import SessionKind
from tests.support import capture_all_logs
from tests.unit.console.fakes import (
    APPROVAL_ID,
    REQUEST_ID,
    START,
    FakeGateway,
    MemoryDatabase,
    action,
    gateway_approval,
    gateway_overview,
    gateway_queue,
    gateway_session,
    made_up_password,
    queue_item,
)
from tests.unit.console.support import LANGUAGES, Answer, call, console
from tests.unit.console.test_console_review import DECIDED, MATRIX

DECISION = f"approvals/{APPROVAL_ID}"
CURSOR = "Ab-_" * 18 + "xyz"
# A script, both quotes, an entity, a template, a right-to-left override and Arabic letters.
HOSTILE = "<script>alert(1)</script>\"'&amp;{{ 7*7 }}{name}‮ مرحبا"


class Visitor:
    """One browser with a full session."""

    def __init__(self, kind: SessionKind = SessionKind.FULL) -> None:
        self.database = MemoryDatabase()
        self.gateway = FakeGateway()
        account = self.database.add(
            "alice.console", made_up_password(), must_change=kind is SessionKind.PASSWORD_CHANGE
        )
        self.token, self.session = self.database.open_session(account, kind)
        self.app = console(database=self.database, gateway=self.gateway)

    def get(self, path: str, method: str = "GET") -> Answer:
        return call(self.app, method, path, [("cookie", f"ag_console={self.token}")])

    def page(self, path: str) -> str:
        answer = self.get(path)
        assert answer.status == 200
        return answer.text


@pytest.fixture
def alice() -> Visitor:
    return Visitor()


def _review(language: str) -> ReviewText:
    return CATALOGUE[language].review


def _escaped(text: str) -> str:
    """As Jinja2 spells it."""
    return escape(text, quote=True).replace("&quot;", "&#34;").replace("&#x27;", "&#39;")


def _main(html: str) -> str:
    return html.split("<main", 1)[1].split("</main>", 1)[0]


def _list(html: str) -> str:
    """The left panel: the queue."""
    return _main(html).split('<section class="list inbox"', 1)[1].split("</section>", 1)[0]


def _detail(html: str) -> str:
    """The right panel: one request."""
    return _main(html).split("<article", 1)[1].split("</article>", 1)[0]


def _rows(html: str) -> list[tuple[str, bool]]:
    """Each row's link, and whether it is the selected one."""
    rows = re.findall(r'<a class="row" href="([^"]*)"( aria-current="true")?>', _list(html))
    return [(href, bool(selected)) for href, selected in rows]


# --- the overview -------------------------------------------------------------------------


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_overview(alice: Visitor, language: str) -> None:
    review = _review(language)
    html = _main(alice.page(f"/{language}/"))
    assert re.findall(r'<p class="figure">(\d+)</p>', html) == ["2", "0"]
    assert review.nothing_waiting not in html and review.needs_operator_note not in html
    assert re.findall(r"<dt>(.*?)</dt>\s*<dd>(\d+)</dd>", html) == [
        (review.states["REJECTED"], "1"),
        (review.states["SUCCEEDED"], "3"),
    ]
    assert f'href="/{language}/approvals"' in html
    assert "10:00 CET" in html and 'datetime="2026-12-13T09:00:00Z"' in html


@pytest.mark.parametrize("language", LANGUAGES)
def test_an_overview_with_nothing_waiting(alice: Visitor, language: str) -> None:
    review = _review(language)
    alice.gateway.overview_answer = gateway_overview(
        pending=0, decided_last_24h={}, needs_operator=2
    )
    html = _main(alice.page(f"/{language}/"))
    assert re.findall(r'<p class="figure">(\d+)</p>', html) == ["0", "2"]
    for text in (review.nothing_waiting, review.nothing_decided, review.needs_operator_note):
        assert text in html


# --- the inbox ----------------------------------------------------------------------------


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_inbox(alice: Visitor, language: str) -> None:
    review = _review(language)
    """One screen: the list, and the first request of the list beside it."""
    review = _review(language)
    first, second = (queue_item(number)["approval_id"] for number in (2, 1))
    alice.gateway.queue_answer = gateway_queue(queue_item(2, 3), queue_item(1, 14))
    alice.gateway.approval_answer = gateway_approval(approval_id=first)
    html = alice.page(f"/{language}/approvals")
    assert alice.gateway.calls == [("session", None), ("queue", None), ("approval", first)]
    assert f'href="/{language}/approvals" aria-current="page"' in html
    assert _rows(html) == [
        (f"/{language}/approvals/{first}", True),
        (f"/{language}/approvals/{second}", False),
    ]
    assert '<main id="content" class="split"' in html
    assert html.index('class="list inbox"') < html.index('<article class="detail"')
    assert html.count("<h1") == 1 and '<h1 class="amt">' in _detail(html)
    assert f"<title>{review.inbox} · " in html
    # Urgent is said in words, not only with a colour.
    above, below = re.findall(r'<a class="row".*?</a>', html, re.DOTALL)
    assert review.urgent in above and review.urgent not in below
    assert review.next_page not in html and review.first_page not in html


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_chosen_request_is_the_selected_row(alice: Visitor, language: str) -> None:
    alice.gateway.queue_answer = gateway_queue(queue_item(2, 3), queue_item(1, 14))
    html = alice.page(f"/{language}/{DECISION}")
    assert [selected for _, selected in _rows(html)] == [False, True]
    assert _rows(html)[1][0] == f"/{language}/{DECISION}"
    assert f"<title>{_review(language).refund_request} · " in html
    # A request that is decided, or on another page of the queue, has no row to mark.
    alice.gateway.queue_answer = gateway_queue(queue_item(2, 3), queue_item(3, 14))
    html = alice.page(f"/{language}/{DECISION}")
    assert [selected for _, selected in _rows(html)] == [False, False]
    assert '<article class="detail"' in html


@pytest.mark.parametrize("language", LANGUAGES)
def test_an_empty_inbox(alice: Visitor, language: str) -> None:
    review = _review(language)
    alice.gateway.queue_answer = gateway_queue(empty=True)
    html = alice.page(f"/{language}/approvals")
    assert alice.gateway.calls == [("session", None), ("queue", None)]
    assert f"<h1>{review.inbox}</h1>" in html and "<article" not in html and "<ol" not in html
    assert _main(html).count(review.nothing_waiting) == 1
    assert review.nothing_waiting not in _list(html)
    # With a request open, it is the list that says so.
    html = alice.page(f"/{language}/{DECISION}")
    assert review.nothing_waiting in _list(html) and review.nothing_waiting not in _detail(html)


@pytest.mark.parametrize("language", LANGUAGES)
def test_an_empty_later_page_does_not_say_that_nothing_waits(alice: Visitor, language: str) -> None:
    review = _review(language)
    alice.gateway.queue_answer = gateway_queue(empty=True)
    for path in ("approvals", DECISION):
        html = alice.page(f"/{language}/{path}?after={CURSOR}")
        assert review.nothing_waiting not in html
        assert f'href="/{language}/approvals">{review.first_page}</a>' in _list(html)


def test_a_first_request_that_went_away_between_the_two_reads(alice: Visitor) -> None:
    """Nobody asked for it by its id, so the page is not a 404."""
    alice.gateway.approval_answer = Refused.NOT_FOUND
    assert alice.get("/es/approvals").status == 503
    assert alice.get(f"/es/{DECISION}").status == 404


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("path", ["approvals", DECISION])
def test_the_pages_of_the_inbox(alice: Visitor, language: str, path: str) -> None:
    review, following = _review(language), CURSOR[::-1]
    alice.gateway.queue_answer = gateway_queue(queue_item(), next_cursor=following)
    html = alice.page(f"/{language}/{path}?after={CURSOR}")
    assert alice.gateway.calls[1:] == [("queue", CURSOR), ("approval", APPROVAL_ID)]
    assert f'href="/{language}/approvals?after={following}" rel="next">{review.next_page}' in html
    assert re.search(rf'href="/{language}/approvals">{review.first_page}</a>', html)
    # Choosing a row keeps the page of the list.
    assert _rows(html) == [(f"/{language}/{DECISION}?after={CURSOR}", True)]
    # The other language shows the same page; a form never sends the cursor.
    for code in LANGUAGES:
        assert f'href="/{code}/{path}?after={CURSOR}"' in html
    assert f'name="next" value="/{language}/{path}"' in html


@pytest.mark.parametrize("path", ["approvals", DECISION])
@pytest.mark.parametrize(
    "query",
    ["after=", "after=%20", "after=a.b", "after=" + "a" * 201, "after=a&after=b", "x=1", "after"],
)
def test_a_query_that_cannot_be_a_cursor_never_reaches_the_gateway(
    alice: Visitor, path: str, query: str
) -> None:
    assert alice.get(f"/es/{path}?{query}").status == 400
    assert alice.gateway.calls == [] and alice.database.extended == []


@pytest.mark.parametrize("path", ["approvals", DECISION])
def test_a_cursor_that_the_gateway_refuses(alice: Visitor, path: str) -> None:
    alice.gateway.queue_answer = Refused.INVALID_CURSOR
    answer = alice.get(f"/es/{path}?after={CURSOR}")
    assert answer.status == 400 and CATALOGUE["es"].errors[400].title in answer.text


# --- the decision screen ------------------------------------------------------------------


@pytest.mark.parametrize("language", LANGUAGES)
def test_a_pending_decision(alice: Visitor, language: str) -> None:
    review = _review(language)
    html = alice.page(f"/{language}/{DECISION}")
    assert alice.gateway.calls == [("session", None), ("queue", None), ("approval", APPROVAL_ID)]
    for text in (
        review.situations["waiting"].chip,
        review.reasons["REFUND_NEEDS_APPROVAL"],
        review.in_scope,
        review.no_agent_statement,
        review.exposure_note,
        review.what_happens,
        review.events["action.approval_requested"],
        *(step.title for step in review.next_steps),
    ):
        assert _escaped(text) in html, text
    assert html.count('aria-current="step"') == 1
    assert '<bdi dir="auto">Ana Ruiz</bdi>' in html
    # The navigation shows that the page belongs to the inbox.
    assert f'href="/{language}/approvals" aria-current="true"' in html
    for code in LANGUAGES:
        assert f'href="/{code}/{DECISION}"' in html


def test_this_request_is_hatched_on_the_ruler(alice: Visitor) -> None:
    """DESIGN_REFERENCE §5: two solid bars, and the accent hatch for this request."""
    detail = _detail(alice.page(f"/es/{DECISION}"))
    assert re.findall(r'<(rect|div) class="bar-(\w+)"', detail) == [
        ("rect", "refunded"),
        ("rect", "reserved"),
        ("div", "own"),
    ]
    css = (STATIC_ROOT / "css" / "console.css").read_text("utf-8")
    [rule] = re.findall(r"^\.bar-own\{(.*)\}$", css, re.MULTILINE)
    assert "repeating-linear-gradient(" in rule
    assert set(re.findall(r"var\((.*?)\)", rule)) == {"--accent", "--accent-soft"}


@pytest.mark.parametrize("language", LANGUAGES)
def test_approve_and_reject_are_links_to_their_confirmation_pages(
    alice: Visitor, language: str
) -> None:
    """TASK-044: no form and no button on the decision screen; nothing is decided here."""
    review = _review(language)
    main = _main(alice.page(f"/{language}/{DECISION}"))
    assert "<form" not in main and "<input" not in main and "<button" not in main
    links = re.findall(r'<a class="btn (btn-danger|btn-primary)" href="([^"]*)">(.*?)</a>', main)
    amount = {"es": f"60,00{chr(0xA0)}€", "en": "€60.00"}[language]
    assert links == [
        ("btn-danger", f"/{language}/{DECISION}/reject", review.reject),
        ("btn-primary", f"/{language}/{DECISION}/approve", review.approve.format(amount=amount)),
    ]
    assert review.no_shortcuts in main
    assert "disabled" not in main and "accesskey" not in main and "autofocus" not in main


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_deadline_is_the_gateways_configuration(alice: Visitor, language: str) -> None:
    """DR-08: no 15 minutes in the copy. Another setting gives another text."""
    window = _review(language).window
    for seconds, minutes in ((900, 15), (2820, 47)):
        alice.gateway.approval_answer = gateway_approval(approval_window_seconds=seconds)
        main = _main(alice.page(f"/{language}/{DECISION}"))
        assert _escaped(window.format(minutes=minutes)) in main
        assert (_escaped(window.format(minutes=15)) in main) is (minutes == 15)


def test_the_page_carries_what_a_confirmation_will_be_bound_to(alice: Visitor) -> None:
    main = _main(alice.page(f"/es/{DECISION}"))
    assert f'data-request-id="{REQUEST_ID}" data-args-fingerprint="{"ab" * 32}"' in main


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize(("row", "expected"), MATRIX.items(), ids=lambda value: str(value))
def test_every_row_of_the_state_matrix(
    alice: Visitor, language: str, row: tuple[str, str, bool, bool], expected: str
) -> None:
    status, state, in_time, decided = row
    alice.gateway.approval_answer = gateway_approval(
        approval_status=status,
        request_state=state,
        expires_at=START + timedelta(minutes=14 if in_time else -1),
        decided=DECIDED if decided else None,
        outcome_reason_code="CUMULATIVE_LIMIT_EXCEEDED" if state == "FAILED" else None,
    )
    review = _review(language)
    main = _main(alice.page(f"/{language}/{DECISION}"))
    assert f">{review.situations[expected].chip}</span>" in main
    waiting = expected == "waiting"
    assert (review.situations[expected].message in main) == (not waiting)
    assert (review.your_decision in main) == waiting
    # The confirmation pages are offered only while it waits and is in time (TASK-044).
    for verb in ("approve", "reject"):
        assert (f'href="/{language}/{DECISION}/{verb}"' in main) == waiting
    assert "<button" not in main
    refresh = rf'href="/{language}/{DECISION}">{review.refresh}</a>'
    assert bool(re.search(refresh, main)) == (expected in ("unknown", "unconfirmed"))
    assert (review.reasons["CUMULATIVE_LIMIT_EXCEEDED"] in main) == (state == "FAILED")
    # UNKNOWN says what to do, and it is never "withdrawn" nor "no money moved".
    assert (_escaped(review.unknown_advice) in main) == (expected == "unknown")
    # Who decided, and when, on every decided row.
    if decided:
        assert f"reviewer-bob {review.today_at.format(time='09:59 CET')}" in main


@pytest.mark.parametrize("language", LANGUAGES)
def test_an_inconsistent_record(alice: Visitor, language: str) -> None:
    alice.gateway.approval_answer = gateway_approval(
        approval_status="REJECTED", request_state="SUCCEEDED"
    )
    main = _main(alice.page(f"/{language}/{DECISION}"))
    assert _review(language).situations["inconsistent"].message in main and "<button" not in main


@pytest.mark.parametrize("language", LANGUAGES)
def test_every_missing_fact_is_not_available(alice: Visitor, language: str) -> None:
    """Never a zero, and never a hole: each gap has the words and the reason."""
    missing = {
        "action": "ARGUMENTS_UNUSABLE",
        "customer": "ORDER_NOT_FOUND",
        "order": "ORDER_NOT_FOUND",
        "policy": "POLICY_NOT_FOUND",
        "scale": "OTHER_SHAPE",
        "cumulative.at_request": "NOT_RECORDED",
        "cumulative.now": "ARGUMENTS_UNUSABLE",
        "events": "TRUNCATED",
    }
    alice.gateway.approval_answer = gateway_approval(
        action=None,
        customer=None,
        order=None,
        policy=None,
        scale=None,
        cumulative={"at_request": None, "now": None},
        missing=missing,
    )
    review = _review(language)
    main = _detail(alice.page(f"/{language}/{DECISION}"))
    assert main.count(review.not_available) >= 8
    for code in set(missing.values()) - {"OTHER_SHAPE"}:
        assert review.gaps[code] in main, code
    assert 'role="img"' not in main
    assert "€" not in main and not re.search(r"\b0[.,]00\b", main)


# --- no string is trusted -----------------------------------------------------------------


class _Structure(HTMLParser):
    def __init__(self, html: str) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.feed(html)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        assert not [name for name, _ in attrs if name.startswith("on") or name == "style"]


@pytest.mark.parametrize("language", LANGUAGES)
def test_every_string_of_the_gateway_is_only_text(alice: Visitor, language: str) -> None:
    alice.gateway.answer = gateway_session(HOSTILE, HOSTILE)
    hostile_action = {**action(), "order_label": HOSTILE}
    alice.gateway.queue_answer = gateway_queue(
        queue_item(customer={"name": HOSTILE}, action=hostile_action)
    )
    alice.gateway.approval_answer = gateway_approval(
        agent={"name": HOSTILE},
        tool={"id": HOSTILE, "version": 1},
        customer={"name": HOSTILE, "in_agent_scope": True},
        action=hostile_action,
        policy={"version": 3, "rule_id": HOSTILE, "status": HOSTILE, "sha256": "cd" * 32},
        scale=None,
        reason_code=HOSTILE,
        approval_status="APPROVED",
        request_state="FAILED",
        decided={**DECIDED, "reviewer_name": HOSTILE},
        outcome_reason_code=HOSTILE,
        events=[{"event": HOSTILE, "at": START, "reason_code": HOSTILE}],
        missing={"cumulative.now": HOSTILE, HOSTILE: HOSTILE},
    )
    shown = _escaped(HOSTILE)
    for path in (f"/{language}/approvals", f"/{language}/{DECISION}"):
        html = alice.page(path)
        structure = _Structure(html)
        # The one script is the console's own file (TASK-044), after <main>.
        assert structure.tags.count("script") == 1 and html.count("<script") == 1
        assert re.search(r'<script src="/static/[0-9a-f]{16}/console\.js" defer></script>', html)
        assert "<script" not in _main(html) and "49" not in _main(html)
        assert _list(html).count(shown) == 2 and _detail(html).count(shown) >= 10


@pytest.mark.parametrize("path", ["approvals", DECISION])
def test_a_customers_name_is_isolated_from_the_direction_of_the_text(
    alice: Visitor, path: str
) -> None:
    name = "مرحبا (60)"
    alice.gateway.queue_answer = gateway_queue(queue_item(customer={"name": name}))
    alice.gateway.approval_answer = gateway_approval(
        customer={"name": name, "in_agent_scope": True}
    )
    html = alice.page(f"/en/{path}")
    found = len(re.findall(rf'<bdi[^>]* dir="auto">{re.escape(name)}</bdi>', html))
    assert found == html.count(name) > 0


# --- what can go wrong --------------------------------------------------------------------

PATHS = ["approvals", DECISION]
# Every answer that each page is made of, after the one about the session.
PARTS = [
    ("", "overview_answer"),
    *((path, part) for path in PATHS for part in ("queue_answer", "approval_answer")),
]


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize(("path", "which"), [*((path, "answer") for path in ("", *PATHS)), *PARTS])
def test_without_the_gateway_the_page_is_the_fixed_503(
    alice: Visitor, language: str, path: str, which: str
) -> None:
    """Never half a screen: one part without an answer is no page."""
    setattr(alice.gateway, which, _unavailable())
    answer = alice.get(f"/{language}/{path}")
    assert answer.status == 503 and answer.all("set-cookie") == []
    assert CATALOGUE[language].errors[503].title in answer.text
    for known in ("reviewer-alice", "Acme", "Ana Ruiz", "60,00", "€", "<details"):
        assert known not in answer.text
    assert alice.session.revoked is None


def _unavailable() -> GatewayUnavailableError:
    return GatewayUnavailableError()


@pytest.mark.parametrize(("path", "which"), PARTS)
def test_a_session_that_ends_between_two_calls(alice: Visitor, path: str, which: str) -> None:
    setattr(alice.gateway, which, SESSION_ENDED)
    answer = alice.get(f"/es/{path}")
    assert (answer.status, answer.one("location")) == (303, "/es/sign-in?ended=1")


@pytest.mark.parametrize("path", PATHS)
def test_a_temporary_passwords_session_reaches_neither_page(path: str) -> None:
    newcomer = Visitor(SessionKind.PASSWORD_CHANGE)
    answer = newcomer.get(f"/en/{path}")
    assert (answer.status, answer.one("location")) == (303, "/en/password")
    assert newcomer.gateway.calls == []


@pytest.mark.parametrize("path", PATHS)
def test_a_visit_extends_the_session_and_a_head_does_not(alice: Visitor, path: str) -> None:
    assert alice.get(f"/es/{path}", "HEAD").body == b""
    assert alice.database.extended == []
    alice.page(f"/es/{path}")
    assert alice.database.extended == [alice.session.session_id]


def test_nothing_of_a_request_is_logged(alice: Visitor) -> None:
    with capture_all_logs() as logs:
        for path in ("", *PATHS):
            alice.page(f"/es/{path}")
        alice.gateway.approval_answer = Refused.NOT_FOUND
        alice.get(f"/es/{DECISION}")
    assert logs.containing("Ana Ruiz", "6000", "60,00", str(REQUEST_ID), alice.token) == []
