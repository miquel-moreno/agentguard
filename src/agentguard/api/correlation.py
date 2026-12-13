"""The outermost ASGI layer of the gateway and the executor.

The mechanism (correlation id, catch-all, access line) is `agentguard.asgi`, shared with
the reviewer console since TASK-039. This module binds it to the API's fixed 500: the
problem+json `INTERNAL_ERROR` (TASK-018, external audit M02).

Used by the gateway and the executor; the executor puts the id in its logs only and
still decides from the grant alone.
"""

from starlette.types import ASGIApp

from agentguard.api.problems import internal_error, problem_response
from agentguard.asgi import GuardedFastAPIBase, RequestGuardMiddleware


class CorrelationIdMiddleware(RequestGuardMiddleware):
    def __init__(self, app: ASGIApp) -> None:
        super().__init__(app, lambda _scope: problem_response(internal_error()))


class GuardedFastAPI(GuardedFastAPIBase):
    """FastAPI whose outermost layer is `CorrelationIdMiddleware`, in place of
    Starlette's ServerErrorMiddleware."""

    def guard(self, app: ASGIApp) -> ASGIApp:
        return CorrelationIdMiddleware(app)
