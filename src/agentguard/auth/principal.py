"""The authenticated caller. Built only from a verified credential, never from a request."""

import uuid
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

# Agent and reviewer principal names, as operators create them (`support-bot`,
# `reviewer-alice`): no spaces, no free text. One constant for the code (the audit
# payload validator, `agentguard.domain.audit`) and the database: migration 0013 renders
# it into the CHECK constraints `ck_{agent,reviewer}_principals_name_format` (TASK-020;
# the migration keeps a literal copy, a unit test keeps both equal).
PRINCIPAL_NAME_PATTERN: Final = "[A-Za-z0-9][A-Za-z0-9._-]{0,63}"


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
