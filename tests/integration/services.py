"""Integration helpers for TASK-008: service logins, in-process executor, isolated tenants.

- Service engines connect as the real login users (`gateway_app`, `executor_app`) that
  `agentguard.cli.db.bootstrap_logins` creates, with the passwords from the environment
  (the same variables Compose gives the `migrate` service).
- InProcessExecutor implements the gateway's ExecutorClient by running T4 directly on an
  `executor_app` engine; it can simulate a timeout before T4 or a lost response after
  T4 committed.
- make_tenant creates a fresh tenant (agent, in-scope customer, published demo policy,
  one order) so tests that commit refunds or revoke policies never affect each other;
  make_reviewer adds a reviewer with the given tool permissions (TASK-009).
"""

import dataclasses
import uuid
from collections.abc import Mapping
from dataclasses import dataclass

from pydantic import SecretStr
from sqlalchemy import Connection, Engine, text
from sqlalchemy.engine import make_url

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.domain.actions import ActionState
from agentguard.domain.canonical import JsonValue, canonical_text, sha256_hex
from agentguard.domain.revocation import PolicyResult, RevocationReason
from agentguard.domain.tools import ToolCall, validate_tool_call
from agentguard.executor.client import (
    ExecutionResult,
    ExecutorUnavailableError,
    UnavailableCode,
)
from agentguard.executor.service import EngineExecutionStore
from agentguard.persistence.revocation import revoke_policy
from agentguard.seed import DEMO_POLICY_DOCUMENT


def login_url(database_url: str, login: str, password: SecretStr) -> str:
    """`database_url` with the given login's credentials instead of the superuser's."""
    url = make_url(database_url).set(username=login, password=password.get_secret_value())
    return url.render_as_string(hide_password=False)


class InProcessExecutor:
    """ExecutorClient running T4 in this process as `executor_app`."""

    def __init__(self, engine: Engine) -> None:
        self.store = EngineExecutionStore(engine)
        self.calls: list[uuid.UUID] = []
        self.correlation_ids: list[uuid.UUID] = []
        self.fail_before: UnavailableCode | None = None  # never reaches T4
        self.fail_after: UnavailableCode | None = None  # T4 commits, response lost

    def execute(self, grant_id: uuid.UUID, correlation_id: uuid.UUID) -> ExecutionResult:
        self.calls.append(grant_id)
        self.correlation_ids.append(correlation_id)
        if self.fail_before is not None:
            raise ExecutorUnavailableError(self.fail_before)
        outcome = self.store.execute(grant_id)
        if self.fail_after is not None:
            raise ExecutorUnavailableError(self.fail_after)
        if not outcome.decided or outcome.request_id is None or outcome.state is None:
            raise ExecutorUnavailableError(UnavailableCode.HTTP_STATUS)  # the 409 path
        return ExecutionResult(grant_id, outcome.request_id, outcome.state, outcome.reason_code)

    def close(self) -> None:
        return None


@dataclass(frozen=True, slots=True)
class Tenant:
    slug: str
    tenant_id: uuid.UUID
    agent: Principal
    policy_id: uuid.UUID
    order_id: uuid.UUID
    total_minor: int


def make_tenant(
    admin: Engine, total_minor: int = 3_000, document: Mapping[str, JsonValue] | None = None
) -> Tenant:
    """Commit a fresh, isolated tenant (needs tool_definitions, i.e. the module seed).

    Its policy version 1 is published with `document` (default: the demo policy), the
    way the seed publishes (TASK-015 uses it for policies that omit the scope conditions).
    """
    policy: dict[str, JsonValue] = dict(DEMO_POLICY_DOCUMENT if document is None else document)
    slug = f"t-{uuid.uuid4().hex[:12]}"
    tenant_id, agent_id, customer_id, policy_id, order_id = (uuid.uuid4() for _ in range(5))
    with admin.begin() as connection:
        params = {
            "tenant_id": tenant_id,
            "slug": slug,
            "agent_id": agent_id,
            "customer_id": customer_id,
            "policy_id": policy_id,
            "order_id": order_id,
            "document": canonical_text(policy),
            "sha256": sha256_hex(policy),
            "total_minor": total_minor,
        }
        for statement in (
            "INSERT INTO tenants (id, slug, name) VALUES (:tenant_id, :slug, :slug)",
            "INSERT INTO customers (id, tenant_id, name) VALUES (:customer_id, :tenant_id, 'c')",
            "INSERT INTO agent_principals (id, tenant_id, name) "
            "VALUES (:agent_id, :tenant_id, 'agent')",
            "INSERT INTO agent_subject_scopes (tenant_id, agent_id, customer_id) "
            "VALUES (:tenant_id, :agent_id, :customer_id)",
            "INSERT INTO policy_versions "
            "(id, tenant_id, version, status, document, sha256, published_at) "
            "VALUES (:policy_id, :tenant_id, 1, 'published', CAST(:document AS jsonb), "
            ":sha256, clock_timestamp())",
            "INSERT INTO orders (id, tenant_id, customer_id, total_minor, currency) "
            "VALUES (:order_id, :tenant_id, :customer_id, :total_minor, 'EUR')",
        ):
            connection.execute(text(statement), params)
    agent = Principal(tenant_id, slug, PrincipalType.AGENT, agent_id, "agent")
    return Tenant(slug, tenant_id, agent, policy_id, order_id, total_minor)


def publish_next_version(
    admin: Engine, tenant: Tenant, document: Mapping[str, JsonValue]
) -> Tenant:
    """Publish `document` as the tenant's next policy version through the allowed
    lifecycle (0011, TASK-015): the real revocation of the current version
    (`persistence.revocation.revoke_policy`), then the seed's publish path (INSERT as
    `published`). Returns the tenant with its new `policy_id`."""
    result = revoke_policy(
        admin,
        tenant_slug=tenant.slug,
        policy_version_id=tenant.policy_id,
        reason=RevocationReason.OPERATOR_REQUEST,
        operator="ops.alice",
        dry_run=False,
    )
    assert result is not None and result.policy is PolicyResult.REVOKED
    policy_id = uuid.uuid4()
    with admin.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO policy_versions "
                "(id, tenant_id, version, status, document, sha256, published_at) "
                "SELECT :id, :tenant_id, max(version) + 1, 'published', "
                "CAST(:document AS jsonb), :sha256, clock_timestamp() "
                "FROM policy_versions WHERE tenant_id = :tenant_id"
            ),
            {
                "id": policy_id,
                "tenant_id": tenant.tenant_id,
                "document": canonical_text(dict(document)),
                "sha256": sha256_hex(dict(document)),
            },
        )
    return dataclasses.replace(tenant, policy_id=policy_id)


def refund_call(order_id: uuid.UUID, amount_minor: int, currency: str = "EUR") -> ToolCall:
    return validate_tool_call(
        "refund.create",
        1,
        {"order_id": str(order_id), "amount_minor": amount_minor, "currency": currency},
    )


def request_state(connection: Connection, request_id: uuid.UUID) -> ActionState:
    state = connection.execute(
        text("SELECT state FROM action_requests WHERE id = :id"), {"id": request_id}
    ).scalar_one()
    return ActionState(state)


def make_reviewer(
    admin: Engine, tenant: Tenant, name: str, tools: tuple[str, ...] = ("refund.create",)
) -> Principal:
    """Commit a reviewer in `tenant`, permitted for `tools`."""
    reviewer_id = uuid.uuid4()
    with admin.begin() as connection:
        connection.execute(
            text("INSERT INTO reviewer_principals (id, tenant_id, name) VALUES (:id, :t, :name)"),
            {"id": reviewer_id, "t": tenant.tenant_id, "name": name},
        )
        for tool_id in tools:
            connection.execute(
                text(
                    "INSERT INTO reviewer_tool_permissions (tenant_id, reviewer_id, tool_id) "
                    "VALUES (:t, :r, :tool)"
                ),
                {"t": tenant.tenant_id, "r": reviewer_id, "tool": tool_id},
            )
    return Principal(tenant.tenant_id, tenant.slug, PrincipalType.REVIEWER, reviewer_id, name)
