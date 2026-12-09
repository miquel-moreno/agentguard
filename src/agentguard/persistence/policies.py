"""Loading a tenant's published policy, and the full decision: load -> facts -> evaluate.

Every failure to obtain a trustworthy, valid policy is a deny (T12, fail closed):

- NO_POLICY: the tenant has no published policy version.
- POLICY_INTEGRITY_ERROR: the stored `sha256` differs from the hash of the stored
  document, so the document cannot be trusted to be the one that was published.
- POLICY_INVALID: the document is not strict JSON (for example a float), has no RFC 8785
  canonical form here (an integer beyond ±(2**53 - 1)), or does not satisfy the policy
  model.

Database errors are not turned into decisions: they propagate, no decision exists, and
the caller (T-007) answers 503 without any effect.

Since TASK-012, `decide` (T1) holds the version's shared advisory lock from the
selection to the end of T1 (`load_locked_policy`), like T2-T4, so a request can never
be committed on a version after the revocation's sweep of that version.

Since TASK-015 (audit finding M06) T1 reads the document, hash and status it decides on
**after** taking that lock: before the lock it only identifies the published version
(`_SELECT_PUBLISHED_POLICY` selects the id alone), then re-checks the status and reads
the content by id under the lock (`_SELECT_POLICY_CONTENT`). T2-T4 and R lock the
version too but read only its status, never its content. A published version's content
cannot change anyway (0011 trigger), so the read under the lock is what the decision,
its hash and its version id are bound to.

Since TASK-017 (audit finding M01, PO decision C4 = B) T1 of a `refund.create` request
whose policy was loaded takes the order's exclusive advisory lock right after the
shared policy lock (lock order: policy -> order advisory -> request rows), computes the
order's cumulative amount (`persistence.cumulative`) and passes it to the evaluator as
`Facts.cumulative_minor`; `decide_request` returns it with the decision so that T1
records exactly the amount the thresholds saw. The lock is taken for every such request,
also when the order turns out to be outside the agent's scope (the guard then denies
before any rule): taking it does not depend on what the facts say, and it is harmless.
When no trustworthy policy exists (NO_POLICY, POLICY_INTEGRITY_ERROR, POLICY_INVALID)
the request is denied before any rule: no order lock, no cumulative (recorded NULL).
"""

import dataclasses
import uuid
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import Connection, text

from agentguard.auth.principal import Principal
from agentguard.domain.canonical import NonCanonicalValueError, sha256_hex
from agentguard.domain.evaluator import Decision, PolicyMeta, deny, evaluate
from agentguard.domain.policy import PolicyDocument, PolicyInvalidError, parse_policy
from agentguard.domain.strict_json import StrictJsonError, parse_strict_json
from agentguard.domain.tools import CUMULATIVE_AMOUNT_TOOL, RefundCreateArgsV1, ToolCall
from agentguard.persistence.cumulative import cumulative_before_t1
from agentguard.persistence.facts import gather_facts
from agentguard.persistence.locks import lock_order_exclusive, lock_policy_shared
from agentguard.testing.hooks import T1_AFTER_POLICY_LOCK, pause_point

MAX_POLICY_DOCUMENT_BYTES = 256 * 1024

# Identifies the published version only (its id): nothing read here is decided on. At
# most one row: uq_policy_versions_one_published_per_tenant.
_SELECT_PUBLISHED_POLICY = text(
    "SELECT id FROM policy_versions WHERE tenant_id = :tenant_id AND status = 'published'"
)

_POLICY_STATUS = text(
    "SELECT status FROM policy_versions WHERE tenant_id = :tenant_id AND id = :policy_version_id"
)

# The content decided on, by id and only while published (in T1: under the version's
# shared lock). The document is read as text and parsed strictly here, independent of
# driver JSON decoding.
_SELECT_POLICY_CONTENT = text(
    "SELECT document::text AS document_text, sha256 FROM policy_versions "
    "WHERE tenant_id = :tenant_id AND id = :policy_version_id AND status = 'published'"
)

# T1 selects the published version at most this often (the second time only after a
# revocation committed between the selection and the lock).
_SELECTIONS = 2

PolicyFailureCode = Literal["NO_POLICY", "POLICY_INVALID", "POLICY_INTEGRITY_ERROR"]


@dataclass(frozen=True, slots=True)
class PublishedPolicy:
    document: PolicyDocument
    meta: PolicyMeta


@dataclass(frozen=True, slots=True)
class PolicyUnavailable:
    reason_code: PolicyFailureCode
    policy_version_id: uuid.UUID | None
    # Set only when the stored hash was verified against the document.
    policy_sha256: str | None

    def decision(self) -> Decision:
        return deny(self.reason_code, self.policy_version_id, self.policy_sha256)


_NO_POLICY = PolicyUnavailable("NO_POLICY", None, None)


def _published_version_id(connection: Connection, tenant_id: uuid.UUID) -> uuid.UUID | None:
    row = connection.execute(_SELECT_PUBLISHED_POLICY, {"tenant_id": tenant_id}).one_or_none()
    if row is None:
        return None
    version_id: uuid.UUID = row.id
    return version_id


def _load_version(
    connection: Connection, tenant_id: uuid.UUID, version_id: uuid.UUID
) -> PublishedPolicy | PolicyUnavailable:
    """Read the content of `version_id` (if still published) and verify it."""
    row = connection.execute(
        _SELECT_POLICY_CONTENT, {"tenant_id": tenant_id, "policy_version_id": version_id}
    ).one_or_none()
    if row is None:  # no longer published
        return _NO_POLICY
    stored_sha256 = str(row.sha256)
    document_text = str(row.document_text)

    try:
        raw = parse_strict_json(document_text.encode("utf-8"), max_bytes=MAX_POLICY_DOCUMENT_BYTES)
    except (StrictJsonError, UnicodeEncodeError):
        return PolicyUnavailable("POLICY_INVALID", version_id, None)

    try:
        computed_sha256 = sha256_hex(raw)
    except NonCanonicalValueError:
        # Strict JSON without a canonical form (an integer beyond ±(2**53 - 1)).
        return PolicyUnavailable("POLICY_INVALID", version_id, None)
    if computed_sha256 != stored_sha256:
        return PolicyUnavailable("POLICY_INTEGRITY_ERROR", version_id, None)

    try:
        document = parse_policy(raw)
    except PolicyInvalidError:
        return PolicyUnavailable("POLICY_INVALID", version_id, stored_sha256)
    return PublishedPolicy(document, PolicyMeta(version_id, stored_sha256))


def load_published_policy(
    connection: Connection, tenant_id: uuid.UUID
) -> PublishedPolicy | PolicyUnavailable:
    """Load and verify the tenant's published policy, without a lock (T1 uses
    `load_locked_policy`); never returns an unverified one."""
    version_id = _published_version_id(connection, tenant_id)
    if version_id is None:
        return _NO_POLICY
    return _load_version(connection, tenant_id, version_id)


def load_locked_policy(
    connection: Connection, tenant_id: uuid.UUID
) -> PublishedPolicy | PolicyUnavailable:
    """The published policy, with its shared advisory lock held until the transaction ends.

    T1's part of ADR-002 item 4 (TASK-012): identify the published version, take its
    shared lock (revocation takes the exclusive one), then re-read its status under the
    lock. Still `published` -> the version cannot be revoked before this transaction
    ends, so a request decided under it is either committed before the revocation's
    sweep (which then revokes it) or never. No longer `published` (a revocation
    committed in between) -> select once more; if that version is not published either,
    or none is, the existing fail-closed decision: NO_POLICY (deny).

    The document and hash are read and verified only then, under the lock (TASK-015):
    nothing read before the lock is decided on.
    """
    for _ in range(_SELECTIONS):
        version_id = _published_version_id(connection, tenant_id)
        if version_id is None:  # NO_POLICY: nothing to lock
            return _NO_POLICY
        lock_policy_shared(connection, version_id)
        pause_point(T1_AFTER_POLICY_LOCK)
        status = connection.execute(
            _POLICY_STATUS, {"tenant_id": tenant_id, "policy_version_id": version_id}
        ).scalar_one_or_none()
        if status == "published":
            return _load_version(connection, tenant_id, version_id)
    return _NO_POLICY


@dataclass(frozen=True, slots=True)
class Decided:
    decision: Decision
    # The amount the thresholds compared (`refund.create` with a loaded policy), else
    # None. T1 records it in `action_requests.cumulative_minor`.
    cumulative_minor: int | None


def _locked_cumulative(connection: Connection, principal: Principal, call: ToolCall) -> int | None:
    """T1's order lock and cumulative amount for a `refund.create` call, else None."""
    args = call.args
    if call.tool_id != CUMULATIVE_AMOUNT_TOOL or not isinstance(args, RefundCreateArgsV1):
        return None
    lock_order_exclusive(connection, args.order_id)
    before = cumulative_before_t1(connection, principal.tenant_id, args.order_id)
    return before + args.amount_minor


def decide_request(connection: Connection, principal: Principal, call: ToolCall) -> Decided:
    """Decide `call` for `principal` under its tenant's published policy (fail closed),
    returning the cumulative amount the decision used (see the module docstring).

    The policy version's shared lock (`load_locked_policy`) and, for `refund.create`,
    the order's exclusive advisory lock are held from here until the caller's
    transaction (T1) ends.
    """
    loaded = load_locked_policy(connection, principal.tenant_id)
    if isinstance(loaded, PolicyUnavailable):
        return Decided(loaded.decision(), None)
    cumulative = _locked_cumulative(connection, principal, call)
    facts = dataclasses.replace(
        gather_facts(connection, principal, call), cumulative_minor=cumulative
    )
    return Decided(evaluate(loaded.document, loaded.meta, call, facts), cumulative)


def decide(connection: Connection, principal: Principal, call: ToolCall) -> Decision:
    """Decide `call` for `principal` under its tenant's published policy (fail closed).

    The decision of `decide_request`; the locks are held until the caller's transaction
    (T1) ends.
    """
    return decide_request(connection, principal, call).decision
