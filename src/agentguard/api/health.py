"""Liveness (/healthz) and readiness (/readyz) endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from agentguard.correlation import get_logger
from agentguard.db import DatabaseProbe, get_database_probe

logger = get_logger(__name__)

router = APIRouter(tags=["health"])

PROBLEM_JSON = "application/problem+json"


@router.get("/healthz")
def healthz() -> dict[str, str]:
    """Liveness: the process is up and serving. Never touches the database."""
    return {"status": "ok"}


@router.get("/readyz", response_model=None)
def readyz(
    probe: Annotated[DatabaseProbe, Depends(get_database_probe)],
) -> dict[str, str] | JSONResponse:
    """Readiness: the app can serve real traffic, i.e. the database answers SELECT 1."""
    try:
        probe.ping()
    except SQLAlchemyError as exc:
        # The type name only: the message and a traceback can quote SQL, the URL or
        # driver text (TASK-018, external audit M02).
        logger.warning("readiness check failed: %s", type(exc).__name__)
        return JSONResponse(
            status_code=503,
            media_type=PROBLEM_JSON,
            content={
                "type": "about:blank",
                "title": "Service Unavailable",
                "status": 503,
                "detail": "Database is not reachable.",
            },
        )
    return {"status": "ready"}
