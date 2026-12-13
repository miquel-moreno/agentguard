"""The gateway's routes for the reviewer console, `/internal/v1/console` (ADR-004 §5).

TASK-039 adds the mount point only: there is no route yet (the first ones come with
TASK-042 and TASK-043). Every route added to `router` inherits the service-token check.

- Without AGENTGUARD_CONSOLE_TOKEN nothing is mounted: the v0.1 stack runs as it did.
- The token is compared in constant time; a missing, repeated or ambiguous
  `Authorization` header is refused (ADR-004 Amendment 1, DR-10). An agent's or a
  reviewer's API key is not the token, so it gets the same 401.
"""

from typing import Final

from fastapi import APIRouter, Depends, FastAPI, Request
from pydantic import SecretStr

from agentguard.api.problems import ProblemError
from agentguard.auth.service_token import token_matches
from agentguard.correlation import get_logger

logger = get_logger(__name__)

CONSOLE_PREFIX: Final = "/internal/v1/console"
UNAUTHORIZED_DETAIL: Final = "Missing or invalid service credentials."


def require_console_service_token(request: Request) -> None:
    expected: bytes = request.app.state.console_token
    if not token_matches(request.headers.getlist("authorization"), expected):
        logger.info("console service authentication failed")
        raise ProblemError(
            401,
            "Unauthorized",
            UNAUTHORIZED_DETAIL,
            {"WWW-Authenticate": "Bearer"},
            extensions={"code": "UNAUTHORIZED"},
        )


router = APIRouter(
    prefix=CONSOLE_PREFIX,
    tags=["console"],
    dependencies=[Depends(require_console_service_token)],
)


def mount_console_routes(app: FastAPI, token: SecretStr | None) -> None:
    """Mount `router` on the gateway iff the console token is configured."""
    if token is None:
        return
    app.state.console_token = token.get_secret_value().encode("utf-8")
    app.include_router(router)
