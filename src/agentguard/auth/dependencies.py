"""FastAPI authentication dependencies: ``Authorization: Bearer <api key>`` only.

The principal and tenant come only from the verified credential. Every authentication
failure (missing header, wrong scheme, malformed key, unknown prefix, wrong secret,
revoked key, disabled principal) raises the same 401 with a byte-identical body and
``WWW-Authenticate: Bearer``, so a caller cannot tell which check failed. A valid key
of the wrong principal type for the route gets 403.

Nothing here logs the key, its hash or the Authorization header. Failure logs carry a
fixed reason code only.
"""

from typing import Annotated, NoReturn

from fastapi import Depends, Request
from sqlalchemy import Engine

from agentguard.api.problems import ProblemError
from agentguard.auth.keys import InvalidKeyError, key_matches, parse_key
from agentguard.auth.principal import Principal, PrincipalType
from agentguard.correlation import get_logger
from agentguard.persistence.credentials import CredentialStore, EngineCredentialStore

logger = get_logger(__name__)

UNAUTHORIZED_DETAIL = "Missing or invalid credentials."
FORBIDDEN_DETAIL = "This credential is not permitted to use this endpoint."


def unauthorized() -> ProblemError:
    return ProblemError(401, "Unauthorized", UNAUTHORIZED_DETAIL, {"WWW-Authenticate": "Bearer"})


def forbidden() -> ProblemError:
    return ProblemError(403, "Forbidden", FORBIDDEN_DETAIL)


def get_credential_store(request: Request) -> CredentialStore:
    engine: Engine = request.app.state.engine
    return EngineCredentialStore(engine)


def _reject(reason: str) -> NoReturn:
    # `reason` is one of the fixed codes below, never caller-supplied data.
    logger.info("authentication failed: %s", reason)
    raise unauthorized()


def _bearer_token(request: Request) -> str | None:
    """Return the token of exactly one ``Bearer <token>`` header, else None."""
    values = request.headers.getlist("authorization")
    if len(values) != 1:
        return None
    scheme, separator, token = values[0].partition(" ")
    # The auth-scheme is case-insensitive (RFC 9110 §11.1); the token is checked strictly
    # by parse_key, which rejects any whitespace.
    if not separator or scheme.lower() != "bearer" or not token:
        return None
    return token


def require_principal(
    request: Request,
    store: Annotated[CredentialStore, Depends(get_credential_store)],
) -> Principal:
    """Authenticate any principal (agent or reviewer)."""
    token = _bearer_token(request)
    if token is None:
        _reject("missing_or_not_bearer")
    try:
        key = parse_key(token)
    except InvalidKeyError:
        _reject("malformed_key")

    record = store.find_by_prefix(key.prefix)
    # Always hash and compare, also when the prefix is unknown (no timing shortcut).
    matched = key_matches(key, None if record is None else record.key_hash)
    if record is None or not matched:
        _reject("unknown_prefix_or_wrong_secret")
    if record.revoked:
        _reject("revoked_key")
    if not record.principal_active:
        _reject("principal_disabled")
    return record.principal


def require_agent(principal: Annotated[Principal, Depends(require_principal)]) -> Principal:
    if principal.principal_type is not PrincipalType.AGENT:
        raise forbidden()
    return principal


def require_reviewer(principal: Annotated[Principal, Depends(require_principal)]) -> Principal:
    if principal.principal_type is not PrincipalType.REVIEWER:
        raise forbidden()
    return principal
