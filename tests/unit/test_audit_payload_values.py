"""U7 (TASK-018, external audit M02): audit payload values have their catalogued shape.

The catalogue pinned key names only; `validate_payload_values(event_type, payload)` now
also checks every value: a hyphenated UUID for every `*_id` key (except `tool_id`, a
registered tool), a known reason code, an int `tool_version`, a known `effect`, an aware
ISO timestamp for `expires_at`, and the fixed vocabularies of the credential and
revocation events. Anything else is a violation, reported by key name and fixed text,
never by value.

Every payload builder is checked: the pure builders (`reconcile.audit_payload`,
`revocation.action_payload` / `policy_payload`) are called; the builders written inline
in a transaction are rebuilt here from the same enums, and a completeness test makes
sure every catalogued (event, shape) pair has at least one example. The owner-run
integration sweep runs the same validator over every stored row.
"""

import datetime
import uuid
from collections.abc import Mapping

import pytest

from agentguard.auth.keys import generate_key
from agentguard.domain.approvals import GrantReason, ReviewReason
from agentguard.domain.audit import (
    CATALOGUE,
    KNOWN_REASON_CODES,
    OUTCOME_UNKNOWN_CAUSES,
    Channel,
    validate_payload_values,
)
from agentguard.domain.execution import ReasonCode
from agentguard.domain.policy import SYSTEM_REASON_CODES
from agentguard.domain.reads import ReadReason
from agentguard.domain.reconcile import Resolve, ResolveReason
from agentguard.domain.revocation import RevocationReason, RevocationScope
from agentguard.executor.client import UnavailableCode
from agentguard.persistence import accounts as accounts_module
from agentguard.persistence import approvals as approvals_module
from agentguard.persistence import reconcile as reconcile_module
from agentguard.persistence import revocation as revocation_module

Payload = Mapping[str, object]


def _id() -> str:
    return str(uuid.uuid4())


def _examples() -> list[tuple[str, Payload]]:
    """(event_type, payload) as every builder in src/ writes them."""
    examples: list[tuple[str, Payload]] = []
    add = examples.append
    # T1 (persistence.actions): action.requested, with system and rule reason codes.
    for effect, reason in (
        ("allow", "REFUND_WITHIN_AUTO_LIMIT"),
        ("require_approval", "REFUND_NEEDS_REVIEW"),
        *(("deny", code) for code in sorted(SYSTEM_REASON_CODES)),
    ):
        for tool_id in ("refund.create", "orders.read"):
            add(
                (
                    "action.requested",
                    {
                        "request_id": _id(),
                        "tool_id": tool_id,
                        "tool_version": 1,
                        "effect": effect,
                        "reason_code": reason,
                    },
                )
            )
    now = datetime.datetime.now(datetime.UTC)
    add(
        (
            "action.approval_requested",
            {"request_id": _id(), "approval_id": _id(), "expires_at": now.isoformat()},
        )
    )
    # T2 (persistence.approvals), every reviewer outcome with its audited reason; from the
    # console (TASK-044, DR-12) the same payload with `channel`.
    for event in approvals_module._EVENTS.values():
        for reason in ReviewReason:
            t2: dict[str, object] = {
                "request_id": _id(),
                "approval_id": _id(),
                "reason_code": approvals_module._AUDIT_REASONS.get(reason, reason.value),
                "reviewer_id": _id(),
                "reviewer_correlation_id": _id(),
            }
            add((event, t2))
            add((event, {**t2, "channel": Channel.CONSOLE.value}))
    # T3 (persistence.grants): end without a grant, grant issued, outcome unknown.
    for reason in GrantReason:
        for event in ("action.expired", "action.revoked"):
            add((event, {"request_id": _id(), "reason_code": reason.value}))
    add(("action.grant_issued", {"request_id": _id(), "grant_id": _id()}))
    for cause in UnavailableCode:
        add(("action.outcome_unknown", {"request_id": _id(), "reason_code": cause.value}))
    # T4 (executor.service), with and without the approval, the refund on success.
    for reason in ReasonCode:
        t4 = {"request_id": _id(), "grant_id": _id(), "reason_code": reason.value}
        for event in (
            "action.expired",
            "action.revoked",
            "action.failed",
            "action.integrity_error",
        ):
            add((event, dict(t4)))
            add((event, {**t4, "approval_id": _id()}))
        add(("action.execution_refused", dict(t4)))
    add(
        (
            "action.executed",
            {"request_id": _id(), "grant_id": _id(), "reason_code": "EXECUTED", "refund_id": _id()},
        )
    )
    # R (persistence.reads).
    for reason in ReadReason:
        for event in ("action.read_served", "action.revoked"):
            add((event, {"request_id": _id(), "reason_code": reason.value}))
    # Reconciler (pure builder).
    decisions = {
        ResolveReason.RECONCILED_NO_EFFECT: Resolve(
            ResolveReason.RECONCILED_NO_EFFECT, grant_id=uuid.uuid4()
        ),
        ResolveReason.DISPATCH_ABANDONED: Resolve(ResolveReason.DISPATCH_ABANDONED),
        ResolveReason.APPROVAL_DEADLINE_PASSED: Resolve(
            ResolveReason.APPROVAL_DEADLINE_PASSED, approval_id=uuid.uuid4()
        ),
    }
    for reason, decision in decisions.items():
        add(
            (
                reconcile_module.RESOLUTION_EVENTS[reason],
                reconcile_module.audit_payload(uuid.uuid4(), decision),
            )
        )
    # Revocation CLI (pure builders).
    for scope in RevocationScope:
        for revocation_reason in RevocationReason:
            add(
                (
                    revocation_module.EVENT_ACTION_REVOKED,
                    revocation_module.action_payload(uuid.uuid4(), revocation_reason, scope),
                )
            )
    for revocation_reason in RevocationReason:
        add(
            (
                revocation_module.EVENT_POLICY_REVOKED,
                revocation_module.policy_payload(uuid.uuid4(), revocation_reason, 0),
            )
        )
    # Account CLI (pure builder).
    for account_event in (
        accounts_module.EVENT_CREATED,
        accounts_module.EVENT_DISABLED,
        accounts_module.EVENT_RESET,
    ):
        add((account_event, accounts_module.account_payload(uuid.uuid4(), uuid.uuid4())))
    # Key CLI (cli.keys).
    key = generate_key()
    for principal_type, name in (("agent", "support-bot"), ("reviewer", "reviewer-alice")):
        add(
            (
                "api_credential.issued",
                {
                    "credential_id": _id(),
                    "key_prefix": key.prefix,
                    "principal_type": principal_type,
                    "principal_id": _id(),
                    "principal_name": name,
                },
            )
        )
        add(
            (
                "api_credential.revoked",
                {
                    "credential_id": _id(),
                    "key_prefix": key.prefix,
                    "principal_type": principal_type,
                    "principal_id": _id(),
                },
            )
        )
    return examples


EXAMPLES = _examples()


@pytest.mark.parametrize(("event_type", "payload"), EXAMPLES)
def test_every_builder_payload_validates(event_type: str, payload: Payload) -> None:
    assert validate_payload_values(event_type, payload) == ()


def test_every_catalogued_shape_has_an_example() -> None:
    covered = {(event, frozenset(payload)) for event, payload in EXAMPLES}
    for event, spec in CATALOGUE.items():
        for shape in spec.payload_shapes:
            assert (event, shape) in covered, (event, sorted(shape))


def test_known_reason_codes_are_every_enum_the_code_audits() -> None:
    assert {c.value for c in UnavailableCode} == OUTCOME_UNKNOWN_CAUSES
    expected = (
        set(SYSTEM_REASON_CODES)
        | {c.value for c in ReasonCode}
        | {c.value for c in GrantReason}
        | {approvals_module._AUDIT_REASONS.get(c, c.value) for c in ReviewReason}
        | {c.value for c in ReadReason}
        | {c.value for c in ResolveReason}
        | {c.value for c in RevocationReason}
        | OUTCOME_UNKNOWN_CAUSES
    )
    assert expected <= KNOWN_REASON_CODES


# --- rejections -----------------------------------------------------------------------------

_T4 = {"request_id": _id(), "grant_id": _id(), "reason_code": "EXECUTED", "refund_id": _id()}
_REQUESTED = {
    "request_id": _id(),
    "tool_id": "refund.create",
    "tool_version": 1,
    "effect": "allow",
    "reason_code": "REFUND_WITHIN_AUTO_LIMIT",
}
_T2 = {
    "request_id": _id(),
    "approval_id": _id(),
    "reason_code": "APPROVED",
    "reviewer_id": _id(),
    "reviewer_correlation_id": _id(),
}
_ISSUED = {
    "credential_id": _id(),
    "key_prefix": generate_key().prefix,
    "principal_type": "agent",
    "principal_id": _id(),
    "principal_name": "support-bot",
}

REJECTED: dict[str, tuple[str, Payload, str]] = {
    "free_text_reason": (
        "action.executed",
        {**_T4, "reason_code": "refund approved, customer AGSENTINEL called"},
        "reason_code",
    ),
    "free_text_rule_reason": (
        "action.requested",
        {**_REQUESTED, "reason_code": "allowed because AGSENTINEL"},
        "reason_code",
    ),
    "unknown_reason": ("action.executed", {**_T4, "reason_code": "NOT_A_REASON"}, "reason_code"),
    "non_uuid_id": ("action.executed", {**_T4, "grant_id": "AGSENTINEL_ID"}, "grant_id"),
    "unhyphenated_id": ("action.executed", {**_T4, "refund_id": uuid.uuid4().hex}, "refund_id"),
    "int_id": ("action.executed", {**_T4, "request_id": 42}, "request_id"),
    "amount_key": ("action.executed", {**_T4, "amount_minor": 1500}, "amount_minor"),
    "amount_in_reason": ("action.executed", {**_T4, "reason_code": 1500}, "reason_code"),
    "nested_value": ("action.executed", {**_T4, "reason_code": {"x": "EXECUTED"}}, "reason_code"),
    "list_value": ("action.executed", {**_T4, "request_id": [_id()]}, "request_id"),
    "unknown_key": ("action.executed", {**_T4, "note": "EXECUTED"}, "note"),
    "account_login_as_id": (
        "console_account.created",
        {"account_id": "AGSENTINEL.login", "reviewer_id": _id()},
        "account_id",
    ),
    "account_login_key": (
        "console_account.reset",
        {"account_id": _id(), "reviewer_id": _id(), "login_name": "AGSENTINEL"},
        "login_name",
    ),
    "string_tool_version": (
        "action.requested",
        {**_REQUESTED, "tool_version": "1"},
        "tool_version",
    ),
    "bool_tool_version": ("action.requested", {**_REQUESTED, "tool_version": True}, "tool_version"),
    "float_tool_version": ("action.requested", {**_REQUESTED, "tool_version": 1.0}, "tool_version"),
    "unregistered_tool": ("action.requested", {**_REQUESTED, "tool_id": "shell.exec"}, "tool_id"),
    "unknown_effect": ("action.requested", {**_REQUESTED, "effect": "maybe"}, "effect"),
    "naive_expiry": (
        "action.approval_requested",
        {"request_id": _id(), "approval_id": _id(), "expires_at": "2026-12-09T10:00:00"},
        "expires_at",
    ),
    "text_expiry": (
        "action.approval_requested",
        {"request_id": _id(), "approval_id": _id(), "expires_at": "tomorrow AGSENTINEL"},
        "expires_at",
    ),
    "bad_prefix": ("api_credential.issued", {**_ISSUED, "key_prefix": "AGSENTINEL"}, "key_prefix"),
    "full_key_as_prefix": (
        "api_credential.issued",
        {**_ISSUED, "key_prefix": generate_key().value},
        "key_prefix",
    ),
    "bad_principal_type": (
        "api_credential.issued",
        {**_ISSUED, "principal_type": "admin"},
        "principal_type",
    ),
    "free_text_name": (
        "api_credential.issued",
        {**_ISSUED, "principal_name": "Alice Smith, phone AGSENTINEL"},
        "principal_name",
    ),
    "bad_scope": (
        "action.revoked",
        {"request_id": _id(), "reason_code": "SECURITY_INCIDENT", "revocation": "everything"},
        "revocation",
    ),
    "negative_count": (
        "policy.revoked",
        {"policy_version_id": _id(), "reason_code": "POLICY_ERROR", "requests_revoked": -1},
        "requests_revoked",
    ),
    "bool_count": (
        "policy.revoked",
        {"policy_version_id": _id(), "reason_code": "POLICY_ERROR", "requests_revoked": True},
        "requests_revoked",
    ),
    "unknown_channel": ("action.approved", {**_T2, "channel": "AGSENTINEL"}, "channel"),
    "api_as_channel": ("action.approved", {**_T2, "channel": "api"}, "channel"),
    "int_channel": ("action.rejected", {**_T2, "channel": 1}, "channel"),
    "list_channel": ("action.rejected", {**_T2, "channel": ["console"]}, "channel"),
    "uppercase_channel": ("action.revoked", {**_T2, "channel": "CONSOLE"}, "channel"),
}


@pytest.mark.parametrize("name", sorted(REJECTED))
def test_a_value_outside_its_shape_is_rejected_by_key_name_only(name: str) -> None:
    event_type, payload, key = REJECTED[name]
    violations = validate_payload_values(event_type, payload)
    assert violations != ()
    assert any(v.startswith(f"{key}:") for v in violations), violations
    for violation in violations:
        assert "AGSENTINEL" not in violation
        for value in payload.values():
            if isinstance(value, str) and len(value) > 8:
                assert value not in violation


def test_an_uncatalogued_event_type_is_rejected() -> None:
    assert validate_payload_values("action.teleported", {"request_id": _id()}) != ()
