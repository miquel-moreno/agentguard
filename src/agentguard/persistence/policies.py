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
"""

import uuid
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import Connection, text

from agentguard.auth.principal import Principal
from agentguard.domain.canonical import NonCanonicalValueError, sha256_hex
from agentguard.domain.evaluator import Decision, PolicyMeta, deny, evaluate
from agentguard.domain.policy import PolicyDocument, PolicyInvalidError, parse_policy
from agentguard.domain.strict_json import StrictJsonError, parse_strict_json
from agentguard.domain.tools import ToolCall
from agentguard.persistence.facts import gather_facts
from agentguard.persistence.locks import lock_policy_shared
from agentguard.testing.hooks import T1_AFTER_POLICY_LOCK, pause_point

MAX_POLICY_DOCUMENT_BYTES = 256 * 1024

# The document is read as text and parsed strictly here, independent of driver JSON
# decoding. At most one row: uq_policy_versions_one_published_per_tenant.
_SELECT_PUBLISHED_POLICY = text(
    "SELECT id, document::text AS document_text, sha256 "
    "FROM policy_versions "
    "WHERE tenant_id = :tenant_id AND status = 'published'"
)

_POLICY_STATUS = text(
    "SELECT status FROM policy_versions WHERE tenant_id = :tenant_id AND id = :policy_version_id"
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


def load_published_policy(
    connection: Connection, tenant_id: uuid.UUID
) -> PublishedPolicy | PolicyUnavailable:
    """Load and verify the tenant's published policy; never returns an unverified one."""
    row = connection.execute(_SELECT_PUBLISHED_POLICY, {"tenant_id": tenant_id}).one_or_none()
    if row is None:
        return _NO_POLICY
    version_id: uuid.UUID = row.id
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


def _version_id(loaded: PublishedPolicy | PolicyUnavailable) -> uuid.UUID | None:
    if isinstance(loaded, PublishedPolicy):
        return loaded.meta.policy_version_id
    return loaded.policy_version_id


def load_locked_policy(
    connection: Connection, tenant_id: uuid.UUID
) -> PublishedPolicy | PolicyUnavailable:
    """The published policy, with its shared advisory lock held until the transaction ends.

    T1's part of ADR-002 item 4 (TASK-012): select the published version, take its
    shared lock (revocation takes the exclusive one), then re-read its status under the
    lock. Still `published` -> the version cannot be revoked before this transaction
    ends, so a request decided under it is either committed before the revocation's
    sweep (which then revokes it) or never. No longer `published` (a revocation
    committed in between) -> select once more; if that version is not published either,
    or none is, the existing fail-closed decision: NO_POLICY (deny).
    """
    loaded = load_published_policy(connection, tenant_id)
    for attempt in range(_SELECTIONS):
        version_id = _version_id(loaded)
        if version_id is None:  # NO_POLICY: nothing to lock
            return loaded
        lock_policy_shared(connection, version_id)
        pause_point(T1_AFTER_POLICY_LOCK)
        status = connection.execute(
            _POLICY_STATUS, {"tenant_id": tenant_id, "policy_version_id": version_id}
        ).scalar_one_or_none()
        if status == "published":
            return loaded
        if attempt + 1 < _SELECTIONS:
            loaded = load_published_policy(connection, tenant_id)
    return _NO_POLICY


def decide(connection: Connection, principal: Principal, call: ToolCall) -> Decision:
    """Decide `call` for `principal` under its tenant's published policy (fail closed).

    The policy version's shared lock is held from here until the caller's transaction
    (T1) ends (`load_locked_policy`).
    """
    loaded = load_locked_policy(connection, principal.tenant_id)
    if isinstance(loaded, PolicyUnavailable):
        return loaded.decision()
    facts = gather_facts(connection, principal, call)
    return evaluate(loaded.document, loaded.meta, call, facts)
