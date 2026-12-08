"""The authenticated caller. Built only from a verified credential, never from a request."""

import uuid
from dataclasses import dataclass
from enum import StrEnum


class PrincipalType(StrEnum):
    AGENT = "agent"
    REVIEWER = "reviewer"


@dataclass(frozen=True, slots=True)
class Principal:
    tenant_id: uuid.UUID
    tenant_slug: str
    principal_type: PrincipalType
    principal_id: uuid.UUID
    name: str
