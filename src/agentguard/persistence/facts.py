"""Facts about a tool call's resource, computed from the database for the evaluator.

Both facts are booleans derived from tenant-filtered queries, so they reveal nothing
about other tenants: an order of another tenant and a nonexistent order look the same.

Since TASK-015 the evaluator requires both before any rule (deny
`RESOURCE_OUT_OF_SCOPE` otherwise), and T4 re-runs the same scoped query
(`persistence.orders.get_agent_order`) after its locks.
"""

from sqlalchemy import Connection

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.domain.evaluator import Facts
from agentguard.domain.tools import OrderToolArgs, ToolCall
from agentguard.persistence.orders import get_order, get_tenant_order

_NO_FACTS = Facts(subject_in_scope=False, resource_tenant_matches=False)


def gather_facts(connection: Connection, principal: Principal, call: ToolCall) -> Facts:
    """Compute `subject_in_scope` and `resource_tenant_matches` for `call`.

    - resource_tenant_matches: the order exists in the principal's tenant.
    - subject_in_scope: an agent principal may see the order through its subject scopes
      (`get_order`). Only agents make tool calls; any other principal is never in scope.
    A call without a known resource gets both facts false (fail closed).
    """
    if not isinstance(call.args, OrderToolArgs):
        return _NO_FACTS
    order_id = call.args.order_id
    # The scoped query also filters by tenant, so a hit settles both facts at once.
    if (
        principal.principal_type is PrincipalType.AGENT
        and get_order(connection, principal, order_id) is not None
    ):
        return Facts(subject_in_scope=True, resource_tenant_matches=True)
    in_tenant = get_tenant_order(connection, principal.tenant_id, order_id) is not None
    return Facts(subject_in_scope=False, resource_tenant_matches=in_tenant)
