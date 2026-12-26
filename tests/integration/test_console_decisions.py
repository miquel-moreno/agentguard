"""Integration (owner-run): approving and rejecting in the console, against PostgreSQL and over
TCP (TASK-044; ADR-004 §5 "Review binding", §8 "Races"; Amendment 1 DR-03, DR-08, DR-12;
Amendment 6).

The console and the gateway run as two servers (`serving_stack`), the gateway with an
in-process executor (T4 as `executor_app`). Every test ends with the SQL oracle (O1 to O9), the
payload values and every chain of the tenant verified (`assert_global_invariants`).

- DR-03, the binding: a form is good only for its approval, its request, its arguments, its
  verb, its session and ten minutes; the gateway compares the body with the stored request
  before T2 (409 `REVIEW_MISMATCH`: no event, no row, no dispatch); scope is the identical 404.
- DR-12, the channel: `"channel": "console"` on the four T2 events written through the
  console, with T2's actors; never on the API-key path, whose payload is unchanged.
- DR-08, the races, driven with the pause points: two reviewers, a double submit, the
  reviewer's own opposite verb, the deadline before T2 and between T2 and T4, policy and
  action revocation, sign-out, reset and disable during a decision, an answer lost before T2,
  after T2 and after T4, REVOKED before and after an approval, APPROVED/FAILED,
  APPROVED/EXPIRED and UNKNOWN (never revoked).
"""

import json
import re
import threading
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import Engine, text

from agentguard.console.catalogue import CATALOGUE
from agentguard.console.catalogue_review import ReviewText
from agentguard.console.confirmation import Confirmation, Verb, confirmation_token, issued_at_text
from agentguard.console.session import csrf_token
from agentguard.domain.actions import ActionState
from agentguard.executor.client import ExecutionResult, UnavailableCode
from agentguard.persistence.accounts import DisableResult, disable_account
from agentguard.persistence.actions import StoredAction
from agentguard.persistence.locks import lock_policy_exclusive
from agentguard.testing import hooks
from agentguard.testing.hooks import Crash, Gate
from tests.integration.console_support import (
    OPERATOR,
    Browser,
    Person,
    Reply,
    Stack,
    request,
    serving_stack,
)
from tests.integration.invariants import assert_global_invariants
from tests.integration.revocation_support import (
    approval_of,
    as_admin,
    audit_count,
    enable_pause_points,
    events,
    grant_count,
    move_approval_deadline_into_the_past,
    pending_approval,
    refund_count,
    reject,
    revoke_action_now,
    revoke_policy_now,
    scalar,
    state,
    submit,
    wait_for_advisory_waiters,
    wait_for_row_lock_waiters,
)
from tests.integration.services import InProcessExecutor, Tenant, make_tenant

pytestmark = pytest.mark.integration

PREFIX = "/internal/v1/console"
TOTAL = 100_000
RESULT_TIMEOUT = 30
T2_EVENTS = ("action.approved", "action.rejected", "action.approval_expired", "action.revoked")


@pytest.fixture(autouse=True)
def _hooks(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from enable_pause_points(monkeypatch)


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    as_admin(module_engine, "DELETE FROM console.sign_in_throttle")
    return make_tenant(module_engine, total_minor=TOTAL)


class HeldExecutor(InProcessExecutor):
    """T4 in this process; `hold_before` / `hold_after` keep the answer back until set, so the
    console's call can end first. `before_t4` runs just before T4 (a deadline that passes)."""

    def __init__(self, engine: Engine) -> None:
        super().__init__(engine)
        self.hold_before: threading.Event | None = None
        self.hold_after: threading.Event | None = None
        self.before_t4: Any = None

    def execute(self, grant_id: uuid.UUID, correlation_id: uuid.UUID) -> ExecutionResult:
        if self.hold_before is not None:
            assert self.hold_before.wait(RESULT_TIMEOUT)
        if self.before_t4 is not None:
            self.before_t4()
        result = super().execute(grant_id, correlation_id)
        if self.hold_after is not None:
            assert self.hold_after.wait(RESULT_TIMEOUT)
        return result


@pytest.fixture
def executor(executor_engine: Engine) -> HeldExecutor:
    return HeldExecutor(executor_engine)


@pytest.fixture
def stack(
    tenant: Tenant, console_engine: Engine, gateway_engine: Engine, executor: HeldExecutor
) -> Iterator[Stack]:
    with serving_stack(console_engine, gateway_engine, executor_client=executor) as running:
        yield running


@pytest.fixture
def alice(module_engine: Engine, tenant: Tenant) -> Person:
    return Person(module_engine, tenant)


@pytest.fixture
def bob(module_engine: Engine, tenant: Tenant) -> Person:
    return Person(module_engine, tenant)


def _review(language: str) -> ReviewText:
    return CATALOGUE[language].review


_HIDDEN = re.compile(r'<input type="hidden" name="([a-z_]+)" value="([^"]*)">')


class Decider:
    """One signed-in browser that decides through the console's pages."""

    def __init__(self, stack: Stack, person: Person, language: str = "en") -> None:
        self.stack = stack
        self.person = person
        self.browser = Browser(stack, language)
        assert self.browser.sign_in(person.login, person.password).status == 303
        self.language = language

    @property
    def token(self) -> str:
        assert self.browser.cookie is not None
        return self.browser.cookie

    def path(self, approval_id: uuid.UUID, verb: Verb) -> str:
        return f"/{self.language}/approvals/{approval_id}/{verb.value}"

    def form(self, approval_id: uuid.UUID, verb: Verb) -> dict[str, str]:
        """The confirmation page's form, as the browser would send it."""
        page = self.browser.send("GET", self.path(approval_id, verb))
        assert page.status == 200, page.status
        section = page.text.split('<form class="confirm-form"', 1)[1].split("</form>", 1)[0]
        return dict(_HIDDEN.findall(section))

    def send(self, approval_id: uuid.UUID, verb: Verb, form: dict[str, str]) -> Reply:
        return self.browser.send("POST", self.path(approval_id, verb), form)

    def decide(self, approval_id: uuid.UUID, verb: Verb) -> Reply:
        return self.send(approval_id, verb, self.form(approval_id, verb))

    def screen(self, approval_id: uuid.UUID) -> Reply:
        return self.browser.send("GET", f"/{self.language}/approvals/{approval_id}")

    def gateway(self, approval_id: object, verb: Verb, body: dict[str, str]) -> Reply:
        """The console's own call, sent directly: what a forged console could send."""
        headers = {
            "Authorization": f"Bearer {self.stack.service_token}",
            "X-Console-Session": self.token,
            "Content-Type": "application/json",
        }
        path = f"{PREFIX}/approvals/{approval_id}/{verb.value}"
        return request(self.stack.gateway, "POST", path, headers, json.dumps(body))


@dataclass(frozen=True)
class Facts:
    """What a refused decision must leave as it was."""

    approval: tuple[uuid.UUID, str]
    state: ActionState
    events: int
    all_events: int
    grants: int
    refunds: int
    executor_calls: int


def _facts(admin: Engine, tenant: Tenant, action: StoredAction, executor: HeldExecutor) -> Facts:
    return Facts(
        approval_of(admin, action.id),
        state(admin, action.id),
        len(events(admin, action.id)),
        audit_count(admin),
        grant_count(admin, action.id),
        refund_count(admin, tenant.tenant_id),
        len(executor.calls),
    )


def _approval(admin: Engine, action: StoredAction) -> uuid.UUID:
    return approval_of(admin, action.id)[0]


def _binding(admin: Engine, action: StoredAction) -> dict[str, str]:
    fingerprint = scalar(
        admin, "SELECT args_fingerprint FROM action_requests WHERE id = :r", r=action.id
    )
    return {"request_id": str(action.id), "args_fingerprint": str(fingerprint)}


def _nothing_sent(answer: Reply, language: str = "en") -> None:
    assert answer.status == 400, answer.status
    assert _review(language).nothing_sent in answer.text


def _t2_events(admin: Engine, action: StoredAction) -> list[Any]:
    return [e for e in events(admin, action.id) if e.event_type in T2_EVENTS]


def _invariants(admin: Engine, tenant: Tenant) -> None:
    assert_global_invariants(admin, tenant.slug, tenant.tenant_id)


def _revoke_policy_without_sweep(admin: Engine, tenant: Tenant) -> None:
    """The policy revoked as T2 would find it (the sweep's own path is `revoke_policy_now`)."""
    with admin.begin() as connection:
        lock_policy_exclusive(connection, tenant.policy_id)
        connection.execute(
            text(
                "UPDATE policy_versions SET status = 'revoked', revoked_at = clock_timestamp() "
                "WHERE id = :id"
            ),
            {"id": tenant.policy_id},
        )


# --- the happy paths, and the channel (DR-12) ----------------------------------------------


@pytest.mark.parametrize("language", ["es", "en"])
def test_approve_through_the_console_refunds_and_records_the_channel(
    stack: Stack,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
    language: str,
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    decider = Decider(stack, alice, language)
    answer = decider.decide(approval_id, Verb.APPROVE)
    assert answer.status == 303
    assert answer.location == f"/{language}/approvals/{approval_id}"
    assert state(module_engine, action.id) is ActionState.SUCCEEDED
    assert len(executor.calls) == 1 and refund_count(module_engine, tenant.tenant_id) == 1
    [approved] = _t2_events(module_engine, action)
    assert approved.event_type == "action.approved"
    assert (approved.actor_type, approved.actor_id) == (
        "reviewer",
        str(alice.reviewer.principal_id),
    )
    assert approved.payload["channel"] == "console"
    assert approved.payload["reviewer_id"] == str(alice.reviewer.principal_id)
    # Only T2's event has the channel: T3's and T4's are unchanged.
    others = [e for e in events(module_engine, action.id) if e.event_type not in T2_EVENTS]
    assert all("channel" not in e.payload for e in others)
    # The gateway says so to the console, and the screen shows the decision.
    screen = decider.screen(approval_id)
    assert screen.status == 200
    assert _review(language).situations["refunded"].chip in screen.text
    _invariants(module_engine, tenant)


def test_reject_through_the_console(
    stack: Stack, alice: Person, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    answer = Decider(stack, alice).decide(approval_id, Verb.REJECT)
    assert answer.status == 303
    assert approval_of(module_engine, action.id)[1] == "REJECTED"
    assert state(module_engine, action.id) is ActionState.REJECTED
    [rejected] = _t2_events(module_engine, action)
    assert (rejected.event_type, rejected.actor_type) == ("action.rejected", "reviewer")
    assert rejected.payload["channel"] == "console"
    assert grant_count(module_engine, action.id) == 0
    _invariants(module_engine, tenant)


def test_the_api_key_path_writes_no_channel_and_the_same_keys(
    stack: Stack,
    alice: Person,
    bob: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
) -> None:
    """DR-12: T2 through the reviewer API is byte for byte what it was. The same T2, the
    console's and the API's, differ only by the one key."""
    by_api = pending_approval(gateway_engine, tenant)
    by_console = pending_approval(gateway_engine, tenant)
    assert reject(gateway_engine, bob.reviewer, _approval(module_engine, by_api)) is not None
    decided = Decider(stack, alice).decide(_approval(module_engine, by_console), Verb.REJECT)
    assert decided.status == 303
    [api] = _t2_events(module_engine, by_api)
    [console] = _t2_events(module_engine, by_console)
    assert "channel" not in api.payload
    with module_engine.connect() as connection:
        raw = connection.execute(
            text(
                "SELECT payload::text FROM audit_events "
                "WHERE event_type = 'action.rejected' AND payload->>'request_id' = :r"
            ),
            {"r": str(by_api.id)},
        ).scalar_one()
    assert "channel" not in raw
    assert set(console.payload) - set(api.payload) == {"channel"}
    assert set(api.payload) == set(console.payload) - {"channel"}
    _invariants(module_engine, tenant)


def test_the_channel_is_read_back_and_an_api_decision_has_none(
    stack: Stack,
    alice: Person,
    bob: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
) -> None:
    by_api = pending_approval(gateway_engine, tenant)
    by_console = pending_approval(gateway_engine, tenant)
    reject(gateway_engine, bob.reviewer, _approval(module_engine, by_api))
    decider = Decider(stack, alice)
    decider.decide(_approval(module_engine, by_console), Verb.REJECT)
    headers = {
        "Authorization": f"Bearer {stack.service_token}",
        "X-Console-Session": decider.token,
    }
    read = {
        name: json.loads(
            request(
                stack.gateway, "GET", f"{PREFIX}/approvals/{_approval(module_engine, a)}", headers
            ).body
        )
        for name, a in (("api", by_api), ("console", by_console))
    }
    assert read["console"]["decided"]["channel"] == "console"
    assert read["console"]["decided"]["is_me"] is True
    assert "decided.channel" not in read["console"]["missing"]
    assert read["api"]["decided"]["channel"] is None
    assert read["api"]["decided"]["is_me"] is False
    assert read["api"]["missing"]["decided.channel"] == "NOT_RECORDED"


def test_a_deadline_passed_before_t2_expires_it_with_the_channel(
    stack: Stack, alice: Person, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    """DR-08 "deadline at T2", and `action.approval_expired` with the channel."""
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    decider = Decider(stack, alice)
    form = decider.form(approval_id, Verb.APPROVE)
    move_approval_deadline_into_the_past(module_engine, action.id)
    answer = decider.send(approval_id, Verb.APPROVE, form)
    assert answer.status == 409
    review = _review("en")
    assert review.not_recorded in answer.text
    assert review.situations["expired"].message in answer.text
    [expired] = _t2_events(module_engine, action)
    assert (expired.event_type, expired.actor_type, expired.actor_id) == (
        "action.approval_expired",
        "service",
        "gateway",
    )
    assert expired.payload["channel"] == "console"
    assert grant_count(module_engine, action.id) == 0
    # The confirmation page of an elapsed request has no form: back to the screen.
    page = decider.browser.send("GET", decider.path(approval_id, Verb.REJECT))
    assert page.status == 303
    _invariants(module_engine, tenant)


def test_a_policy_revoked_before_t2_revokes_it_with_the_channel(
    stack: Stack, alice: Person, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    decider = Decider(stack, alice)
    form = decider.form(approval_id, Verb.APPROVE)
    _revoke_policy_without_sweep(module_engine, tenant)
    answer = decider.send(approval_id, Verb.APPROVE, form)
    assert answer.status == 409
    assert _review("en").situations["revoked"].message in answer.text
    [revoked] = _t2_events(module_engine, action)
    assert (revoked.event_type, revoked.actor_type, revoked.actor_id) == (
        "action.revoked",
        "service",
        "gateway",
    )
    assert revoked.payload["channel"] == "console"
    assert state(module_engine, action.id) is ActionState.REVOKED
    _invariants(module_engine, tenant)


# --- the binding (DR-03): six ways to send the wrong thing --------------------------------


def test_two_requests_with_the_same_arguments_are_not_interchangeable(
    stack: Stack,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
) -> None:
    first, second = (pending_approval(gateway_engine, tenant) for _ in range(2))
    # The same tool and arguments, so one `request_hash`. The fingerprint also covers the
    # request's id (domain.actions), so it is never the same for two requests.
    sql = "SELECT request_hash FROM action_requests WHERE id = :r"
    assert scalar(module_engine, sql, r=first.id) == scalar(module_engine, sql, r=second.id)
    fingerprints = {_binding(module_engine, a)["args_fingerprint"] for a in (first, second)}
    assert len(fingerprints) == 2
    decider = Decider(stack, alice)
    before = [_facts(module_engine, tenant, a, executor) for a in (first, second)]
    form = decider.form(_approval(module_engine, first), Verb.APPROVE)
    # The first one's form on the second one's path: the token signs the first approval.
    _nothing_sent(decider.send(_approval(module_engine, second), Verb.APPROVE, form))
    # The first one's request on the second one's approval, sent to the gateway directly.
    answer = decider.gateway(
        _approval(module_engine, second), Verb.APPROVE, _binding(module_engine, first)
    )
    assert (answer.status, json.loads(answer.body)["code"]) == (409, "REVIEW_MISMATCH")
    assert [_facts(module_engine, tenant, a, executor) for a in (first, second)] == before
    _invariants(module_engine, tenant)


def test_swapped_ids_are_a_mismatch(
    stack: Stack,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
) -> None:
    first = pending_approval(gateway_engine, tenant)
    second = submit(gateway_engine, tenant.agent, tenant.order_id, 7_000)
    decider = Decider(stack, alice)
    before = [_facts(module_engine, tenant, a, executor) for a in (first, second)]
    form = decider.form(_approval(module_engine, first), Verb.APPROVE)
    swapped = {**form, "request_id": str(second.id)}
    _nothing_sent(decider.send(_approval(module_engine, first), Verb.APPROVE, swapped))
    for approval, body in (
        (first, {**_binding(module_engine, first), "request_id": str(second.id)}),
        (first, {**_binding(module_engine, first), **_binding(module_engine, second)}),
        (second, {**_binding(module_engine, second), "args_fingerprint": form["args_fingerprint"]}),
    ):
        answer = decider.gateway(_approval(module_engine, approval), Verb.REJECT, body)
        assert (answer.status, json.loads(answer.body)["code"]) == (409, "REVIEW_MISMATCH")
    assert [_facts(module_engine, tenant, a, executor) for a in (first, second)] == before
    _invariants(module_engine, tenant)


def test_the_opposite_verb_is_never_sent(
    stack: Stack,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    decider = Decider(stack, alice)
    before = _facts(module_engine, tenant, action, executor)
    approve = decider.form(approval_id, Verb.APPROVE)
    _nothing_sent(decider.send(approval_id, Verb.REJECT, approve))
    _nothing_sent(decider.send(approval_id, Verb.REJECT, {**approve, "action": "reject"}))
    _nothing_sent(decider.send(approval_id, Verb.APPROVE, {**approve, "action": "reject"}))
    assert _facts(module_engine, tenant, action, executor) == before
    _invariants(module_engine, tenant)


def test_a_stale_page_records_nothing_of_its_own(
    stack: Stack,
    alice: Person,
    bob: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
) -> None:
    """Alice's page was read before Bob rejected: her approval is a 409 that says so."""
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    decider = Decider(stack, alice)
    form = decider.form(approval_id, Verb.APPROVE)
    assert reject(gateway_engine, bob.reviewer, approval_id) is not None
    after_bob = _facts(module_engine, tenant, action, executor)
    answer = decider.send(approval_id, Verb.APPROVE, form)
    assert answer.status == 409
    assert f"{bob.reviewer.name} already rejected this" in answer.text
    assert "Your decision was not recorded." in answer.text
    assert _facts(module_engine, tenant, action, executor) == after_bob
    _invariants(module_engine, tenant)


def test_an_expired_confirmation_sends_nothing(
    stack: Stack,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    decider = Decider(stack, alice)
    form = decider.form(approval_id, Verb.APPROVE)
    before = _facts(module_engine, tenant, action, executor)
    now = scalar(module_engine, "SELECT clock_timestamp()")
    for issued in (now - timedelta(minutes=10, seconds=5), now + timedelta(minutes=1)):
        bound = Confirmation(
            account_id=alice.row().id,
            approval_id=approval_id,
            request_id=action.id,
            args_fingerprint=form["args_fingerprint"],
            action=Verb.APPROVE,
            issued_at=issued_at_text(issued),
        )
        # Signed correctly with this very session: only its age is wrong.
        aged = {
            **form,
            "issued_at": bound.issued_at,
            "confirmation": confirmation_token(decider.token, bound),
        }
        _nothing_sent(decider.send(approval_id, Verb.APPROVE, aged))
    assert _facts(module_engine, tenant, action, executor) == before
    _invariants(module_engine, tenant)


def test_another_sessions_confirmation_sends_nothing(
    stack: Stack,
    alice: Person,
    bob: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    first = Decider(stack, alice)
    form = first.form(approval_id, Verb.APPROVE)
    # Alice's second session (another browser), and Bob's: each with its own form token.
    others = (Decider(stack, alice), Decider(stack, bob))
    before = _facts(module_engine, tenant, action, executor)
    for other in others:
        mine = {**form, "csrf_token": csrf_token(other.token)}
        _nothing_sent(other.send(approval_id, Verb.APPROVE, mine))
    assert _facts(module_engine, tenant, action, executor) == before
    _invariants(module_engine, tenant)


def test_a_mismatch_is_refused_before_t2_starts(
    stack: Stack,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    decider = Decider(stack, alice)
    crash = Crash(times=100)
    with hooks.installed({hooks.T2_AFTER_LOCKS: crash}):
        body = {**_binding(module_engine, action), "args_fingerprint": "0" * 64}
        for verb in Verb:
            answer = decider.gateway(approval_id, verb, body)
            assert (answer.status, json.loads(answer.body)["code"]) == (409, "REVIEW_MISMATCH")
    assert crash.hits == 0  # T2 never reached its locks
    assert approval_of(module_engine, action.id)[1] == "PENDING"
    assert len(executor.calls) == 0
    _invariants(module_engine, tenant)


def test_another_tenants_approval_is_the_same_404_on_both_routes(
    stack: Stack,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
) -> None:
    other = make_tenant(module_engine, total_minor=TOTAL)
    theirs = pending_approval(gateway_engine, other)
    their_approval = _approval(module_engine, theirs)
    decider = Decider(stack, alice)
    for verb in Verb:
        unknown = decider.gateway(uuid.uuid4(), verb, _binding(module_engine, theirs))
        hidden = decider.gateway(their_approval, verb, _binding(module_engine, theirs))
        assert (hidden.status, hidden.body) == (404, unknown.body)
        assert decider.browser.send("GET", decider.path(their_approval, verb)).status == 404
    assert approval_of(module_engine, theirs.id)[1] == "PENDING"
    assert _t2_events(module_engine, theirs) == []
    _invariants(module_engine, tenant)
    _invariants(module_engine, other)


# --- races (DR-08) --------------------------------------------------------------------------


def test_two_reviewers_at_once_one_decision(
    stack: Stack,
    alice: Person,
    bob: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    alices, bobs = Decider(stack, alice), Decider(stack, bob)
    alice_form = alices.form(approval_id, Verb.APPROVE)
    bob_form = bobs.form(approval_id, Verb.REJECT)
    gate = Gate()
    with hooks.installed({hooks.T2_AFTER_LOCKS: gate}), ThreadPoolExecutor(2) as pool:
        first = pool.submit(alices.send, approval_id, Verb.APPROVE, alice_form)
        gate.wait_reached()
        second = pool.submit(bobs.send, approval_id, Verb.REJECT, bob_form)
        wait_for_row_lock_waiters(module_engine)
        gate.release()
        alice_answer = first.result(timeout=RESULT_TIMEOUT)
        bob_answer = second.result(timeout=RESULT_TIMEOUT)
    assert alice_answer.status == 303
    assert bob_answer.status == 409
    assert f"{alice.reviewer.name} already approved this" in bob_answer.text
    assert [e.event_type for e in _t2_events(module_engine, action)] == ["action.approved"]
    assert state(module_engine, action.id) is ActionState.SUCCEEDED
    assert len(executor.calls) == 1
    _invariants(module_engine, tenant)


def test_a_double_submit_is_one_decision_and_says_so(
    stack: Stack,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    decider = Decider(stack, alice)
    form = decider.form(approval_id, Verb.APPROVE)
    gate = Gate()
    with hooks.installed({hooks.T2_AFTER_LOCKS: gate}), ThreadPoolExecutor(2) as pool:
        first = pool.submit(decider.send, approval_id, Verb.APPROVE, form)
        gate.wait_reached()
        second = pool.submit(decider.send, approval_id, Verb.APPROVE, form)
        wait_for_row_lock_waiters(module_engine)
        gate.release()
        answers = sorted(
            (first.result(timeout=RESULT_TIMEOUT), second.result(timeout=RESULT_TIMEOUT)),
            key=lambda reply: reply.status,
        )
    assert [reply.status for reply in answers] == [303, 409]
    assert "You approved this" in answers[1].text
    assert _review("en").not_recorded not in answers[1].text
    assert [e.event_type for e in _t2_events(module_engine, action)] == ["action.approved"]
    assert len(executor.calls) == 1 and refund_count(module_engine, tenant.tenant_id) == 1
    _invariants(module_engine, tenant)


def test_the_reviewers_own_opposite_verb_leaves_the_first_decision(
    stack: Stack, alice: Person, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    decider = Decider(stack, alice)
    approve, rejection = (decider.form(approval_id, verb) for verb in (Verb.APPROVE, Verb.REJECT))
    assert decider.send(approval_id, Verb.APPROVE, approve).status == 303
    answer = decider.send(approval_id, Verb.REJECT, rejection)
    assert answer.status == 409
    assert "You had already approved this" in answer.text
    assert "this rejection was not recorded" in answer.text
    assert [e.event_type for e in _t2_events(module_engine, action)] == ["action.approved"]
    _invariants(module_engine, tenant)


def test_a_deadline_between_t2_and_t4_ends_it_approved_and_expired(
    stack: Stack,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    executor.before_t4 = lambda: move_approval_deadline_into_the_past(module_engine, action.id)
    decider = Decider(stack, alice)
    assert decider.decide(approval_id, Verb.APPROVE).status == 303
    assert approval_of(module_engine, action.id)[1] == "APPROVED"
    assert state(module_engine, action.id) is ActionState.EXPIRED
    assert refund_count(module_engine, tenant.tenant_id) == 0
    screen = decider.screen(approval_id)
    assert _review("en").situations["ran_out"].chip in screen.text
    _invariants(module_engine, tenant)


def test_a_policy_revocation_during_t2_withdraws_the_approval_before_t3(
    stack: Stack,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
) -> None:
    """REVOKED after approval: the decision stays shown."""
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    decider = Decider(stack, alice)
    form = decider.form(approval_id, Verb.APPROVE)
    gate = Gate()
    with hooks.installed({hooks.T2_AFTER_LOCKS: gate}), ThreadPoolExecutor(2) as pool:
        approving = pool.submit(decider.send, approval_id, Verb.APPROVE, form)
        gate.wait_reached()
        revoking = pool.submit(revoke_policy_now, module_engine, tenant)
        wait_for_advisory_waiters(module_engine)
        gate.release()
        answer = approving.result(timeout=RESULT_TIMEOUT)
        revoking.result(timeout=RESULT_TIMEOUT)
    assert answer.status == 303  # T2 committed; what followed is read back
    assert approval_of(module_engine, action.id)[1] == "REVOKED"
    assert state(module_engine, action.id) is ActionState.REVOKED
    assert len(executor.calls) == 0 and grant_count(module_engine, action.id) == 0
    [approved, revoked] = [e for e in events(module_engine, action.id) if e.event_type in T2_EVENTS]
    assert approved.payload["channel"] == "console"
    assert "channel" not in revoked.payload  # T3's revocation, not T2's
    screen = decider.screen(approval_id)
    review = _review("en")
    assert review.situations["revoked_after_approval"].chip in screen.text
    assert "Approved by you" in screen.text
    _invariants(module_engine, tenant)


def test_an_action_revocation_of_a_pending_request_meanwhile(
    stack: Stack,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
) -> None:
    """REVOKED before any decision: the approval is not recorded; the matrix says why."""
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    decider = Decider(stack, alice)
    form = decider.form(approval_id, Verb.APPROVE)
    revoke_action_now(module_engine, tenant, action.id)
    after = _facts(module_engine, tenant, action, executor)
    answer = decider.send(approval_id, Verb.APPROVE, form)
    assert answer.status == 409
    review = _review("en")
    assert review.not_recorded in answer.text
    assert review.situations["revoked"].message in answer.text
    assert _facts(module_engine, tenant, action, executor) == after
    _invariants(module_engine, tenant)


@pytest.mark.parametrize("ending", ["sign-out", "reset", "disable"])
def test_the_session_ending_during_t2_waits_for_no_lock(
    stack: Stack,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
    ending: str,
) -> None:
    """No account or session lock across T2: the end of the session commits while T2 holds
    its locks. The decision was admitted before it, so T2 records it."""
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    decider = Decider(stack, alice)
    form = decider.form(approval_id, Verb.APPROVE)
    other_browser = Decider(stack, alice)  # signs out its own session; the first one stays

    def end() -> None:
        if ending == "sign-out":
            assert decider.browser.post("sign-out").status == 303
        elif ending == "reset":
            alice.reset()
        else:
            disabled = disable_account(
                module_engine, tenant_slug=tenant.slug, login_name=alice.login, operator=OPERATOR
            )
            assert disabled is DisableResult.DISABLED

    gate = Gate()
    with hooks.installed({hooks.T2_AFTER_LOCKS: gate}), ThreadPoolExecutor(2) as pool:
        approving = pool.submit(decider.send, approval_id, Verb.APPROVE, form)
        gate.wait_reached()
        pool.submit(end).result(timeout=RESULT_TIMEOUT)  # while T2 waits at its locks
        gate.release()
        answer = approving.result(timeout=RESULT_TIMEOUT)
    assert answer.status == 303  # admitted before the end: T2 recorded it
    assert [e.event_type for e in _t2_events(module_engine, action)] == ["action.approved"]
    assert alice.live_sessions() == (1 if ending == "sign-out" else 0)
    assert stack.admitted_by_gateway(other_browser.token) is (ending == "sign-out")
    # The page that reads it back is the sign-in page now.
    assert decider.screen(approval_id).status == 303
    _invariants(module_engine, tenant)


def test_a_session_ended_before_the_post_sends_nothing(
    stack: Stack,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    decider = Decider(stack, alice)
    form = decider.form(approval_id, Verb.APPROVE)
    alice.reset()  # writes its own `console_account.reset` event
    before = _facts(module_engine, tenant, action, executor)
    answer = decider.send(approval_id, Verb.APPROVE, form)
    assert answer.status == 303 and answer.location == "/en/sign-in?ended=1"
    assert _facts(module_engine, tenant, action, executor) == before
    _invariants(module_engine, tenant)


def test_an_answer_lost_before_t2_is_unconfirmed_and_nothing_happened(
    stack: Stack,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    decider = Decider(stack, alice)
    form = decider.form(approval_id, Verb.APPROVE)
    before = _facts(module_engine, tenant, action, executor)
    with hooks.installed({hooks.T2_AFTER_LOCKS: Crash()}):
        answer = decider.send(approval_id, Verb.APPROVE, form)
    assert answer.status == 502
    assert _review("en").unconfirmed in answer.text
    assert _facts(module_engine, tenant, action, executor) == before
    # Nothing is sent again: reading the stored state shows it still waiting.
    assert _review("en").situations["waiting"].chip in decider.screen(approval_id).text
    assert _facts(module_engine, tenant, action, executor) == before
    _invariants(module_engine, tenant)


@pytest.mark.parametrize("where", ["after-t2", "after-t4"])
def test_an_answer_lost_after_t2_or_t4_is_unconfirmed_and_read_back(
    tenant: Tenant,
    console_engine: Engine,
    gateway_engine: Engine,
    module_engine: Engine,
    executor: HeldExecutor,
    alice: Person,
    where: str,
) -> None:
    hold = threading.Event()
    if where == "after-t2":
        executor.hold_before = hold  # T2 committed, T3 issued the grant, T4 waits
    else:
        executor.hold_after = hold  # T4 committed, its answer waits
    with serving_stack(
        console_engine, gateway_engine, executor_client=executor, decision_timeout_seconds=1.0
    ) as stack:
        action = pending_approval(gateway_engine, tenant)
        approval_id = _approval(module_engine, action)
        decider = Decider(stack, alice)
        answer = decider.decide(approval_id, Verb.APPROVE)
        assert answer.status == 502
        review = _review("en")
        assert review.unconfirmed_title in answer.text
        assert review.see_stored_state in answer.text
        hold.set()
        # The gateway finishes; the console sent one decision and reads the result back.
        for _ in range(50):
            if state(module_engine, action.id) is ActionState.SUCCEEDED:
                break
            threading.Event().wait(0.1)
        assert state(module_engine, action.id) is ActionState.SUCCEEDED
        assert [e.event_type for e in _t2_events(module_engine, action)] == ["action.approved"]
        assert len(executor.calls) == 1 and refund_count(module_engine, tenant.tenant_id) == 1
        assert review.situations["refunded"].chip in decider.screen(approval_id).text
    _invariants(module_engine, tenant)


def test_approved_and_failed_at_execution(
    console_engine: Engine,
    gateway_engine: Engine,
    module_engine: Engine,
    executor: HeldExecutor,
    first_seed_counts: dict[str, int],
) -> None:
    """Two approvals that fit alone and not together: the second fails at T4."""
    small = make_tenant(module_engine, total_minor=12_000)
    person = Person(module_engine, small)
    with serving_stack(console_engine, gateway_engine, executor_client=executor) as stack:
        first, second = (submit(gateway_engine, small.agent, small.order_id, 8_000) for _ in "ab")
        decider = Decider(stack, person)
        for action in (first, second):
            assert decider.decide(_approval(module_engine, action), Verb.APPROVE).status == 303
        assert state(module_engine, first.id) is ActionState.SUCCEEDED
        assert state(module_engine, second.id) is ActionState.FAILED
        screen = decider.screen(_approval(module_engine, second))
        assert _review("en").situations["not_carried_out"].chip in screen.text
    _invariants(module_engine, small)


def test_unknown_is_never_revoked_and_never_said_to_be_nothing(
    stack: Stack,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor: HeldExecutor,
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id = _approval(module_engine, action)
    executor.fail_before = UnavailableCode.TIMEOUT
    decider = Decider(stack, alice)
    assert decider.decide(approval_id, Verb.APPROVE).status == 303
    assert state(module_engine, action.id) is ActionState.UNKNOWN
    revoke_policy_now(module_engine, tenant)
    assert state(module_engine, action.id) is ActionState.UNKNOWN  # exempt from revocation
    screen = decider.screen(approval_id).text
    review = _review("en")
    assert review.unknown_advice in screen
    assert "withdrawn" not in screen.lower().split("<main", 1)[1]
    assert "nothing was refunded" not in screen.lower()
    _invariants(module_engine, tenant)
