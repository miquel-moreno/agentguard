"""Approving and rejecting in the console (TASK-044; ADR-004 §5, §8, Amendment 6): the
confirmation page, the checks of a posted decision in their order, and what each answer of the
gateway becomes. The store and the gateway are fakes: the fake gateway records every call, so a
test sees that a refused form sent nothing and that an accepted one sent exactly one `POST`."""

import re
import uuid
from datetime import timedelta
from html.parser import HTMLParser
from urllib.parse import urlencode

import pytest

from agentguard.console.catalogue import CATALOGUE
from agentguard.console.catalogue_review import ReviewText
from agentguard.console.confirmation import (
    DECISION_FIELDS,
    TOKEN_FIELD,
    VALIDITY_SECONDS,
    Confirmation,
    Verb,
    confirmation_token,
)
from agentguard.console.gateway import SESSION_ENDED, Decision, GatewayUnavailableError, Refused
from agentguard.console.session import csrf_token
from agentguard.domain.accounts import SessionKind
from tests.support import capture_all_logs
from tests.unit.console.fakes import (
    APPROVAL_ID,
    REQUEST_ID,
    START,
    gateway_approval,
)
from tests.unit.console.support import FORM, LANGUAGES, ORIGIN, Answer, call, session_headers
from tests.unit.console.test_console_review import DECIDED
from tests.unit.console.test_console_review_pages import Visitor

VERBS = list(Verb)
FINGERPRINT = "ab" * 32  # the fake approval's
ORDER_LABEL = "0a1b2c3d"  # the fake order's label


def _review(language: str) -> ReviewText:
    return CATALOGUE[language].review


def _confirm_path(language: str, verb: Verb, approval_id: uuid.UUID = APPROVAL_ID) -> str:
    return f"/{language}/approvals/{approval_id}/{verb.value}"


class _Inputs(HTMLParser):
    """The hidden fields and the buttons of a page."""

    def __init__(self) -> None:
        super().__init__()
        self.hidden: list[tuple[str, str]] = []
        self.forms: list[dict[str, str | None]] = []
        self.buttons: list[dict[str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        found = dict(attrs)
        if tag == "input" and found.get("type") == "hidden":
            self.hidden.append((found["name"] or "", found["value"] or ""))
        elif tag == "form":
            self.forms.append(found)
        elif tag == "button":
            self.buttons.append(found)


def _inputs(html: str) -> _Inputs:
    parser = _Inputs()
    parser.feed(html)
    return parser


def _confirmation_form(alice: Visitor, language: str, verb: Verb) -> list[tuple[str, str]]:
    """The fields of the confirmation page's form, as the browser would send them."""
    answer = alice.get(_confirm_path(language, verb))
    assert answer.status == 200
    inputs = _inputs(_decision_form(answer.text))
    [form] = inputs.forms
    assert form["action"] == _confirm_path(language, verb)
    assert form["data-decision"] == verb.value and form["method"] == "post"
    return inputs.hidden


def _decision_form(html: str) -> str:
    """The confirmation page's own form; the shell has others (sign-out, theme, session)."""
    return "<form" + html.split('<form class="confirm-form"', 1)[1].split("</form>", 1)[0]


def _post(
    alice: Visitor,
    path: str,
    fields: list[tuple[str, str]],
    *,
    headers: list[tuple[str, str]] | None = None,
    raw: bytes | None = None,
) -> Answer:
    body = urlencode(fields).encode("ascii") if raw is None else raw
    sent = [("content-type", FORM), ("content-length", str(len(body)))]
    sent += session_headers(alice.token) if headers is None else headers
    return call(alice.app, "POST", path, sent, body)


def _changed(fields: list[tuple[str, str]], name: str, value: str) -> list[tuple[str, str]]:
    return [(key, value if key == name else old) for key, old in fields]


def _nothing_sent(answer: Answer, language: str) -> None:
    review = _review(language)
    assert answer.status == 400
    assert review.nothing_sent in answer.text
    assert CATALOGUE[language].reference in answer.text
    assert re.search(r'<span class="mono reference">[0-9a-f-]{36}</span>', answer.text)
    assert f'href="/{language}/approvals/{APPROVAL_ID}"' in answer.text


@pytest.fixture
def alice() -> Visitor:
    return Visitor()


# --- the confirmation page ----------------------------------------------------------------


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("verb", VERBS)
def test_the_confirmation_page_repeats_what_will_be_decided(
    alice: Visitor, language: str, verb: Verb
) -> None:
    review = _review(language)
    html = alice.page(_confirm_path(language, verb))
    main = html.split("<main", 1)[1].split("</main>", 1)[0]
    amount = {"es": "60,00\xa0€", "en": "€60.00"}[language]
    title = review.confirm_approve_title if verb is Verb.APPROVE else review.confirm_reject_title
    action = review.action_approve if verb is Verb.APPROVE else review.action_reject
    consequence = review.approve_consequence if verb is Verb.APPROVE else review.reject_consequence
    submit = (review.confirm_approve if verb is Verb.APPROVE else review.confirm_reject).format(
        amount=amount
    )
    for text in (title, action, consequence, "EUR", "Ana Ruiz", ORDER_LABEL):
        assert text in main
    assert 'datetime="2026-12-13T09:14:00Z"' in main
    inputs = _inputs(_decision_form(main))
    [button] = inputs.buttons
    assert button["type"] == "submit" and "autofocus" not in button
    assert button["data-sending"] == review.sending
    assert f">{submit}</button>" in main
    assert ("btn-primary" if verb is Verb.APPROVE else "btn-danger") in (button["class"] or "")
    assert f'href="/{language}/approvals/{APPROVAL_ID}"' in main  # the way back
    # No preselection, no reason field, no shortcut.
    assert "<textarea" not in main and "<select" not in main
    assert re.search(r"<input[^>]*\s(checked|autofocus)", main) is None
    assert "accesskey" not in main and "autofocus" not in main
    names = [name for name, _ in inputs.hidden]
    assert sorted(names) == sorted([*DECISION_FIELDS, "csrf_token"])
    hidden = dict(inputs.hidden)
    assert hidden["action"] == verb.value
    assert hidden["request_id"] == str(REQUEST_ID)
    assert hidden["args_fingerprint"] == FINGERPRINT
    assert hidden["csrf_token"] == csrf_token(alice.token)
    assert hidden["issued_at"] == START.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    expected = confirmation_token(
        alice.token,
        Confirmation(
            account_id=alice.session.account.account_id,
            approval_id=APPROVAL_ID,
            request_id=REQUEST_ID,
            args_fingerprint=FINGERPRINT,
            action=verb,
            issued_at=hidden["issued_at"],
        ),
    )
    assert hidden[TOKEN_FIELD] == expected
    # The token is in the form only: never in a link.
    assert f"={expected}" not in main.replace(f'value="{expected}"', "")
    assert alice.gateway.decisions == []
    assert review.reject_consequence != review.approve_consequence


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize(
    "changes",
    [
        {"approval_status": "APPROVED", "request_state": "SUCCEEDED", "decided": DECIDED},
        {"approval_status": "REJECTED", "request_state": "REJECTED", "decided": DECIDED},
        {"approval_status": "EXPIRED", "request_state": "EXPIRED"},
        {"approval_status": "REVOKED", "request_state": "REVOKED"},
        {"approval_status": "APPROVED", "request_state": "UNKNOWN", "decided": DECIDED},
        # Still pending, but its deadline has passed: only T2 can say so for good.
        {"expires_at": START - timedelta(seconds=1)},
    ],
)
def test_only_a_request_that_waits_in_time_gets_a_form(
    alice: Visitor, language: str, changes: dict[str, object]
) -> None:
    alice.gateway.approval_answer = gateway_approval(**changes)
    for verb in VERBS:
        answer = alice.get(_confirm_path(language, verb))
        assert answer.status == 303
        assert answer.one("location") == f"/{language}/approvals/{APPROVAL_ID}"
    assert alice.gateway.decisions == []


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_confirmation_page_of_what_is_not_there(alice: Visitor, language: str) -> None:
    alice.gateway.approval_answer = Refused.NOT_FOUND
    assert alice.get(_confirm_path(language, Verb.APPROVE)).status == 404
    alice.gateway.approval_answer = SESSION_ENDED
    answer = alice.get(_confirm_path(language, Verb.REJECT))
    assert answer.status == 303 and answer.one("location").endswith("sign-in?ended=1")
    alice.gateway.approval_answer = GatewayUnavailableError()
    assert alice.get(_confirm_path(language, Verb.APPROVE)).status == 503
    assert alice.get(_confirm_path(language, Verb.APPROVE) + "?x=1").status == 400
    assert alice.gateway.decisions == []


def test_the_confirmation_pages_need_a_full_session() -> None:
    changing = Visitor(SessionKind.PASSWORD_CHANGE)
    answer = changing.get(_confirm_path("en", Verb.APPROVE))
    assert answer.status == 303 and answer.one("location") == "/en/password"
    nobody = Visitor()
    answer = call(nobody.app, "GET", _confirm_path("en", Verb.APPROVE))
    assert answer.status == 303 and answer.one("location") == "/en/sign-in"
    assert changing.gateway.calls == [] and nobody.gateway.calls == []


# --- a posted decision: the checks in their order, and nothing sent ----------------------


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("verb", VERBS)
def test_a_confirmed_decision_is_one_post_and_a_redirect_to_the_request(
    alice: Visitor, language: str, verb: Verb
) -> None:
    fields = _confirmation_form(alice, language, verb)
    answer = _post(alice, _confirm_path(language, verb), fields)
    assert answer.status == 303
    assert answer.one("location") == f"/{language}/approvals/{APPROVAL_ID}"
    assert alice.gateway.decisions == [(APPROVAL_ID, verb, REQUEST_ID, FINGERPRINT)]
    assert set(alice.gateway.tokens) == {alice.token}


def _refused(alice: Visitor, language: str, answer: Answer) -> None:
    _nothing_sent(answer, language)
    assert alice.gateway.decisions == []


@pytest.mark.parametrize("language", LANGUAGES)
def test_a_wrong_form_token_sends_nothing(alice: Visitor, language: str) -> None:
    fields = _confirmation_form(alice, language, Verb.APPROVE)
    path = _confirm_path(language, Verb.APPROVE)
    for wrong in ("", "x", csrf_token(alice.token)[:-1] + "A", fields[-1][1]):
        _refused(alice, language, _post(alice, path, _changed(fields, "csrf_token", wrong)))
    without = [(name, value) for name, value in fields if name != "csrf_token"]
    _refused(alice, language, _post(alice, path, without))


@pytest.mark.parametrize("language", LANGUAGES)
def test_a_wrong_confirmation_sends_nothing(alice: Visitor, language: str) -> None:
    fields = _confirmation_form(alice, language, Verb.APPROVE)
    path = _confirm_path(language, Verb.APPROVE)
    token = dict(fields)[TOKEN_FIELD]
    other_request = str(uuid.UUID(int=REQUEST_ID.int + 1))
    for name, value in (
        (TOKEN_FIELD, ""),
        (TOKEN_FIELD, token.upper()),
        (TOKEN_FIELD, token[:-1] + ("0" if token[-1] != "0" else "1")),
        (TOKEN_FIELD, csrf_token(alice.token)),  # the form token is not a confirmation
        ("request_id", other_request),
        ("request_id", f"{{{REQUEST_ID}}}"),
        ("request_id", REQUEST_ID.hex),
        ("args_fingerprint", "cd" * 32),
        ("args_fingerprint", FINGERPRINT.upper()),
        ("issued_at", "2026-12-13T09:00:00Z"),
        ("issued_at", "2026-12-13T10:00:00.000000+01:00"),
        ("action", "reject"),
        ("action", "APPROVE"),
    ):
        _refused(alice, language, _post(alice, path, _changed(fields, name, value)))


@pytest.mark.parametrize("language", LANGUAGES)
def test_a_form_for_one_verb_or_approval_is_not_good_for_another(
    alice: Visitor, language: str
) -> None:
    approve = _confirmation_form(alice, language, Verb.APPROVE)
    # The other verb's route: `action` no longer matches; with it changed, the HMAC fails.
    _refused(alice, language, _post(alice, _confirm_path(language, Verb.REJECT), approve))
    swapped = _changed(approve, "action", "reject")
    _refused(alice, language, _post(alice, _confirm_path(language, Verb.REJECT), swapped))
    # Another approval's path: the token signs the path's id.
    other = uuid.UUID(int=APPROVAL_ID.int + 1)
    answer = _post(alice, _confirm_path(language, Verb.APPROVE, other), approve)
    assert answer.status == 400 and _review(language).nothing_sent in answer.text
    assert alice.gateway.decisions == []


@pytest.mark.parametrize("language", LANGUAGES)
def test_another_sessions_form_is_not_good(language: str) -> None:
    alice, bob = Visitor(), Visitor()
    fields = _confirmation_form(alice, language, Verb.APPROVE)
    # Bob's own form token, Alice's confirmation: the confirmation is bound to her session.
    mixed = _changed(fields, "csrf_token", csrf_token(bob.token))
    answer = _post(bob, _confirm_path(language, Verb.APPROVE), mixed)
    _refused(bob, language, answer)
    assert alice.gateway.decisions == []


@pytest.mark.parametrize("language", LANGUAGES)
def test_a_stale_confirmation_sends_nothing(alice: Visitor, language: str) -> None:
    fields = _confirmation_form(alice, language, Verb.APPROVE)
    path = _confirm_path(language, Verb.APPROVE)
    alice.database.wait(VALIDITY_SECONDS)  # exactly ten minutes: still good
    alice.gateway.decide_answer = Decision.SENT
    assert _post(alice, path, fields).status == 303
    assert len(alice.gateway.decisions) == 1
    alice.database.wait(1)
    _nothing_sent(_post(alice, path, fields), language)
    assert len(alice.gateway.decisions) == 1


@pytest.mark.parametrize(
    ("body", "content_type"),
    [
        (b"", FORM),
        (b"x" * 5000, FORM),  # over 4 KiB
        (None, "application/json"),
        (None, "multipart/form-data; boundary=x"),
        ("repeat", FORM),
        ("extra", FORM),
    ],
)
def test_a_body_of_another_shape_sends_nothing(
    alice: Visitor, body: bytes | str | None, content_type: str
) -> None:
    fields = _confirmation_form(alice, "en", Verb.APPROVE)
    if body is None or isinstance(body, str):
        extra = {"repeat": [fields[1]], "extra": [("reason", "because")]}.get(str(body), [])
        raw = urlencode([*fields, *extra]).encode("ascii")
    else:
        raw = body
    sent = [("content-type", content_type), ("content-length", str(len(raw)))]
    answer = call(
        alice.app,
        "POST",
        _confirm_path("en", Verb.APPROVE),
        [*sent, *session_headers(alice.token)],
        raw,
    )
    _refused(alice, "en", answer)


def test_a_query_on_the_post_sends_nothing(alice: Visitor) -> None:
    fields = _confirmation_form(alice, "en", Verb.APPROVE)
    _refused(alice, "en", _post(alice, _confirm_path("en", Verb.APPROVE) + "?again=1", fields))


def test_the_origin_and_the_session_come_first(alice: Visitor) -> None:
    """Before the form is read at all (the existing rules of every `POST`)."""
    fields = _confirmation_form(alice, "en", Verb.APPROVE)
    path = _confirm_path("en", Verb.APPROVE)
    cookie = ("cookie", f"ag_console={alice.token}")
    for headers in (
        [cookie],
        [("origin", "http://localhost:8002"), cookie],
        [("origin", ORIGIN + "/"), cookie],
        [("origin", "null"), cookie],
    ):
        assert _post(alice, path, fields, headers=headers).status == 403
    answer = _post(alice, path, fields, headers=[("origin", ORIGIN)])
    assert answer.status == 303 and answer.one("location") == "/en/sign-in"
    alice.database.sessions.clear()
    answer = _post(alice, path, fields)
    assert answer.status == 303 and answer.one("location") == "/en/sign-in?ended=1"
    assert alice.gateway.decisions == []


def test_a_password_change_session_cannot_decide() -> None:
    changing = Visitor(SessionKind.PASSWORD_CHANGE)
    answer = _post(changing, _confirm_path("en", Verb.APPROVE), [])
    assert answer.status == 303 and answer.one("location") == "/en/password"
    assert changing.gateway.calls == []


# --- the gateway's answer -------------------------------------------------------------------


@pytest.mark.parametrize("language", LANGUAGES)
def test_a_mismatch_is_a_fixed_page(alice: Visitor, language: str) -> None:
    review = _review(language)
    fields = _confirmation_form(alice, language, Verb.APPROVE)
    alice.gateway.decide_answer = Decision.REVIEW_MISMATCH
    answer = _post(alice, _confirm_path(language, Verb.APPROVE), fields)
    assert answer.status == 409
    assert review.mismatch_title in answer.text and review.mismatch in answer.text
    assert 'id="message" tabindex="-1" autofocus' in answer.text
    assert len(alice.gateway.decisions) == 1


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize(
    "answer",
    [Decision.UNCONFIRMED, GatewayUnavailableError()],
    ids=["timeout-or-5xx", "unavailable"],
)
def test_an_unconfirmed_result_is_never_called_a_failure_and_never_sent_again(
    alice: Visitor, language: str, answer: object
) -> None:
    review = _review(language)
    fields = _confirmation_form(alice, language, Verb.APPROVE)
    alice.gateway.decide_answer = answer  # type: ignore[assignment]
    page = _post(alice, _confirm_path(language, Verb.APPROVE), fields)
    if isinstance(answer, Exception):
        # The fake raising is not what the real client does: it answers UNCONFIRMED. The
        # console's general 503 still sends nothing again.
        assert page.status == 503
    else:
        assert page.status == 502
        assert review.unconfirmed_title in page.text and review.unconfirmed in page.text
        assert review.see_stored_state in page.text
        assert f'href="/{language}/approvals/{APPROVAL_ID}"' in page.text
    assert len(alice.gateway.decisions) == 1


@pytest.mark.parametrize("language", LANGUAGES)
def test_an_ended_session_and_a_missing_approval(alice: Visitor, language: str) -> None:
    fields = _confirmation_form(alice, language, Verb.REJECT)
    path = _confirm_path(language, Verb.REJECT)
    alice.gateway.decide_answer = SESSION_ENDED
    answer = _post(alice, path, fields)
    assert answer.status == 303
    assert answer.one("location") == f"/{language}/sign-in?ended=1"
    alice.gateway.decide_answer = Refused.NOT_FOUND
    assert _post(alice, path, fields).status == 404
    assert len(alice.gateway.decisions) == 2  # one per form sent, never a retry


def _decided(*, is_me: bool, status: str, state: str, name: str = "reviewer-bob") -> object:
    decided = {**DECIDED, "is_me": is_me, "reviewer_name": name}
    return gateway_approval(approval_status=status, request_state=state, decided=decided)


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("verb", VERBS)
def test_a_double_submit_is_the_reviewers_own_decision(
    alice: Visitor, language: str, verb: Verb
) -> None:
    review = _review(language)
    fields = _confirmation_form(alice, language, verb)
    status, state = ("APPROVED", "SUCCEEDED") if verb is Verb.APPROVE else ("REJECTED", "REJECTED")
    alice.gateway.decide_answer = Decision.NOT_PENDING
    alice.gateway.after_decide = _decided(  # type: ignore[assignment]
        is_me=True, status=status, state=state, name="alice.console"
    )
    answer = _post(alice, _confirm_path(language, verb), fields)
    assert answer.status == 409
    sentence = review.you_approved if verb is Verb.APPROVE else review.you_rejected
    when = {"es": "a las 09:59 CET", "en": "at 09:59 CET"}[language]
    assert sentence.format(when=when) in answer.text
    assert review.recorded in answer.text
    assert review.not_recorded not in answer.text
    assert len(alice.gateway.decisions) == 1


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_reviewers_own_opposite_decision_stands(alice: Visitor, language: str) -> None:
    review = _review(language)
    fields = _confirmation_form(alice, language, Verb.REJECT)
    alice.gateway.decide_answer = Decision.NOT_PENDING
    alice.gateway.after_decide = _decided(  # type: ignore[assignment]
        is_me=True, status="APPROVED", state="SUCCEEDED", name="alice.console"
    )
    answer = _post(alice, _confirm_path(language, Verb.REJECT), fields)
    assert answer.status == 409
    when = {"es": "a las 09:59 CET", "en": "at 09:59 CET"}[language]
    assert review.you_had_approved.format(when=when) in answer.text
    assert review.already_decided in answer.text


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("verb", VERBS)
def test_someone_else_decided_first(alice: Visitor, language: str, verb: Verb) -> None:
    review = _review(language)
    fields = _confirmation_form(alice, language, verb)
    alice.gateway.decide_answer = Decision.NOT_PENDING
    alice.gateway.after_decide = _decided(  # type: ignore[assignment]
        is_me=False, status="REJECTED", state="REJECTED"
    )
    answer = _post(alice, _confirm_path(language, verb), fields)
    assert answer.status == 409
    when = {"es": "a las 09:59 CET", "en": "at 09:59 CET"}[language]
    expected = review.other_rejected.format(name="reviewer-bob", when=when)
    assert expected in answer.text and review.decided_by_other in answer.text
    if language == "en":
        assert "reviewer-bob already rejected this at 09:59 CET." in answer.text
        assert "Your decision was not recorded." in answer.text


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize(
    ("status", "state", "situation"),
    [("EXPIRED", "EXPIRED", "expired"), ("REVOKED", "REVOKED", "revoked")],
)
def test_an_approval_that_ran_out_or_was_withdrawn_meanwhile(
    alice: Visitor, language: str, status: str, state: str, situation: str
) -> None:
    review = _review(language)
    fields = _confirmation_form(alice, language, Verb.APPROVE)
    alice.gateway.decide_answer = Decision.NOT_PENDING
    alice.gateway.after_decide = gateway_approval(approval_status=status, request_state=state)
    answer = _post(alice, _confirm_path(language, Verb.APPROVE), fields)
    assert answer.status == 409
    assert review.not_recorded_title in answer.text and review.not_recorded in answer.text
    assert review.situations[situation].message in answer.text
    assert review.recorded not in answer.text


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_note_takes_the_focus_and_the_decided_screen_has_no_form(
    alice: Visitor, language: str
) -> None:
    fields = _confirmation_form(alice, language, Verb.APPROVE)
    alice.gateway.decide_answer = Decision.NOT_PENDING
    alice.gateway.after_decide = _decided(  # type: ignore[assignment]
        is_me=False, status="APPROVED", state="SUCCEEDED"
    )
    answer = _post(alice, _confirm_path(language, Verb.APPROVE), fields)
    assert 'role="status" tabindex="-1" autofocus' in answer.text
    article = answer.text.split("<article", 1)[1].split("</article>", 1)[0]
    assert "<form" not in article
    assert f"/approvals/{APPROVAL_ID}/approve" not in article


# --- nothing new in the logs, and no GET decides --------------------------------------------


def test_nothing_of_a_decision_is_logged(alice: Visitor) -> None:
    with capture_all_logs() as logs:
        fields = _confirmation_form(alice, "en", Verb.APPROVE)
        _post(alice, _confirm_path("en", Verb.APPROVE), fields)
        _post(alice, _confirm_path("en", Verb.APPROVE), _changed(fields, "action", "reject"))
        alice.gateway.decide_answer = Decision.UNCONFIRMED
        _post(alice, _confirm_path("en", Verb.APPROVE), fields)
    values = dict(fields)
    for secret in (
        values[TOKEN_FIELD],
        values["csrf_token"],
        values["args_fingerprint"],
        values["issued_at"],
        alice.token,
        "Ana Ruiz",
        "60.00",
        "6000",
    ):
        assert logs.containing(secret) == []


@pytest.mark.parametrize("language", LANGUAGES)
def test_no_get_decides(alice: Visitor, language: str) -> None:
    for path in (
        f"/{language}/",
        f"/{language}/approvals",
        f"/{language}/approvals/{APPROVAL_ID}",
        _confirm_path(language, Verb.APPROVE),
        _confirm_path(language, Verb.REJECT),
    ):
        assert alice.get(path).status == 200
        assert alice.get(path, "HEAD").status == 200
    assert alice.gateway.decisions == []


# --- the session notice (for the script) ----------------------------------------------------


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_session_notice_is_hidden_and_says_when(alice: Visitor, language: str) -> None:
    """The server writes the seconds left from the database's time and the lead; the script
    only unhides it. Its form is the existing "stay signed in" `POST`."""
    for path in (f"/{language}/", f"/{language}/approvals", _confirm_path(language, Verb.REJECT)):
        html = alice.page(path)
        found = re.search(
            r'<div class="banner c-warn session-notice" id="session-notice" role="status" '
            r'data-seconds-left="(\d+)" data-show-before="(\d+)" hidden>(.*?)</div>',
            html,
            re.DOTALL,
        )
        assert found is not None, path
        assert (found[1], found[2]) == ("1800", "120")  # the default idle time, 30 minutes
        assert f'action="/{language}/session/extend"' in found[3]
        assert CATALOGUE[language].stay_signed_in in found[3]


def test_a_short_idle_time_warns_a_quarter_of_it_before() -> None:
    from agentguard.console.pages import NOTICE_LEAD_SECONDS

    pages = Visitor().app.pages
    for idle, lead in ((1800, NOTICE_LEAD_SECONDS), (480, NOTICE_LEAD_SECONDS), (60, 15)):
        notice = pages.session_notice("en", START + timedelta(seconds=idle), START, idle)
        assert (notice.seconds_left, notice.show_before) == (idle, lead)
    late = pages.session_notice("en", START - timedelta(seconds=5), START, 60)
    assert late.seconds_left == 0
