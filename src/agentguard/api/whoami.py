"""GET /v1/whoami: who the presented credential authenticates as."""

from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from agentguard.auth.dependencies import require_principal
from agentguard.auth.principal import Principal, PrincipalType

router = APIRouter(prefix="/v1", tags=["auth"])


class WhoAmI(BaseModel):
    tenant: str
    principal_type: PrincipalType
    name: str


@router.get("/whoami")
def whoami(principal: Annotated[Principal, Depends(require_principal)]) -> WhoAmI:
    return WhoAmI(
        tenant=principal.tenant_slug,
        principal_type=principal.principal_type,
        name=principal.name,
    )
