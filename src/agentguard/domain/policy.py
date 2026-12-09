"""Policy document model (ADR-001): typed data, a closed set of conditions, no expressions.

A document is rejected as a whole if any part is unknown or ambiguous: unknown fields or
condition types, a rule without exactly one `tool_is`, duplicate rule ids, a reason code
reserved for the evaluator itself, or a `require_approval` rule for a read-only tool.
Models are strict (no coercion: `"5000"` and `true` are not amounts) and frozen. All
patterns here are fixed in code; nothing in a policy is ever interpreted as a regular
expression or code.

Read-only tools (`agentguard.domain.tools.ToolSpec.read_only`) take `allow` or `deny`
only (TASK-014, finding B03 of the external audit 2026-12-08): an approved read has no
coherent way to be served in v0.1, so such a rule is a validation error
(`approval_for_read_only_tool`) and a stored policy containing one is invalid
(`POLICY_INVALID`, fail closed).

Tenant and scope are not configurable (TASK-015, finding H03): the evaluator denies a
call whose resource is outside the caller's tenant or whose subject is outside the
agent's scope **before** any rule is looked at (`RESOURCE_OUT_OF_SCOPE`, reserved
below), so no policy can widen them. The `subject_in_scope` and
`resource_tenant_matches` conditions stay valid for compatibility but are redundant: by
the time a rule is evaluated both facts are already true.
"""

from typing import Annotated, Literal, Self

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationError,
    model_validator,
)
from pydantic_core import PydanticCustomError

from agentguard.domain.canonical import JsonValue
from agentguard.domain.tools import TOOL_SPECS

Effect = Literal["allow", "require_approval", "deny"]

# Tool ids with a read-only registered version: `tool_is` names a tool id, not a
# version, so one read-only version is enough to forbid `require_approval` for the id.
READ_ONLY_TOOL_IDS = frozenset(
    tool_id for (tool_id, _), spec in TOOL_SPECS.items() if spec.read_only
)

# Reason codes the evaluator and loader emit themselves; a rule may not reuse them, so a
# reason code always tells whether a rule or the system produced the decision.
SYSTEM_REASON_CODES = frozenset(
    {
        "NO_MATCHING_RULE",
        "EVALUATION_ERROR",
        "NO_POLICY",
        "POLICY_INVALID",
        "POLICY_INTEGRITY_ERROR",
        "RESOURCE_OUT_OF_SCOPE",  # the tenant/scope guard (TASK-015)
    }
)

ToolId = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$", max_length=64)]
RuleId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
# A rule's reason code. Also the shape `action.requested` audits a rule's decision with
# (`agentguard.domain.audit.validate_payload_values`).
REASON_CODE_PATTERN = r"^[A-Z][A-Z0-9_]{2,63}$"
ReasonCode = Annotated[str, Field(pattern=REASON_CODE_PATTERN)]
Currency = Annotated[str, Field(pattern=r"^[A-Z]{3}$")]
AmountMinor = Annotated[int, Field(ge=0)]


def _exact_int(value: object) -> object:
    # Literal[1] alone accepts True and 1.0 (they compare equal to 1), even when strict.
    if type(value) is not int:
        raise PydanticCustomError("int_type", "must be an integer")
    return value


SchemaVersion = Annotated[Literal[1], BeforeValidator(_exact_int)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class ToolIs(_Strict):
    type: Literal["tool_is"]
    value: ToolId


class AmountGt(_Strict):
    type: Literal["amount_gt"]
    value: AmountMinor


class AmountLte(_Strict):
    type: Literal["amount_lte"]
    value: AmountMinor


class CurrencyEq(_Strict):
    type: Literal["currency_eq"]
    value: Currency


# Redundant since TASK-015 (always true when a rule is evaluated: the guard runs first);
# kept so that existing documents, including the seeded demo policy, stay valid.
class SubjectInScope(_Strict):
    type: Literal["subject_in_scope"]


class ResourceTenantMatches(_Strict):
    type: Literal["resource_tenant_matches"]


Condition = Annotated[
    ToolIs | AmountGt | AmountLte | CurrencyEq | SubjectInScope | ResourceTenantMatches,
    Field(discriminator="type"),
]


class Rule(_Strict):
    id: RuleId
    effect: Effect
    reason_code: ReasonCode
    conditions: Annotated[list[Condition], Field(min_length=1, max_length=20)]

    @model_validator(mode="after")
    def _check(self) -> Self:
        if sum(isinstance(c, ToolIs) for c in self.conditions) != 1:
            raise ValueError("a rule needs exactly one tool_is condition")
        if self.reason_code in SYSTEM_REASON_CODES:
            raise ValueError("reason_code is reserved for the evaluator")
        if self.effect == "require_approval" and any(
            isinstance(c, ToolIs) and c.value in READ_ONLY_TOOL_IDS for c in self.conditions
        ):
            raise PydanticCustomError(
                "approval_for_read_only_tool", "require_approval is not allowed for this tool"
            )
        return self


class PolicyDocument(_Strict):
    schema_version: SchemaVersion
    rules: Annotated[list[Rule], Field(min_length=1, max_length=100)]

    @model_validator(mode="after")
    def _unique_rule_ids(self) -> Self:
        ids = [rule.id for rule in self.rules]
        if len(set(ids)) != len(ids):
            raise ValueError("rule ids must be unique")
        return self


class PolicyInvalidError(ValueError):
    """The document does not satisfy the policy model. Carries locations and codes only."""

    def __init__(self, errors: tuple[tuple[str, str], ...]) -> None:
        super().__init__("POLICY_INVALID: " + ", ".join(f"{p or '$'}:{c}" for p, c in errors))
        self.errors = errors


def parse_policy(document: JsonValue) -> PolicyDocument:
    """Validate a stored policy document or raise PolicyInvalidError."""
    try:
        return PolicyDocument.model_validate(document)
    except ValidationError as exc:
        errors = tuple(
            (".".join(str(part) for part in error["loc"]), error["type"])
            for error in exc.errors(include_url=False, include_context=False, include_input=False)
        )
        raise PolicyInvalidError(errors) from None
