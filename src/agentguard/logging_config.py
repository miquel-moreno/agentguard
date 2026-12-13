"""The one logging configuration of every service (TASK-018, external audit M02).

`logging_config()` returns a `logging.config.dictConfig` dict, applied by the launcher
(`python -m agentguard.serve`, through `uvicorn.Config(log_config=...)`) for the gateway,
the executor and the reviewer console (TASK-039) alike:

- one handler, a plain stream to stderr, on the root logger (WARNING);
- `agentguard` at INFO: fixed messages, the correlation id, exception type names only,
  and one access line per request on `agentguard.access` (written by
  `agentguard.asgi.RequestGuardMiddleware`);
- `uvicorn` / `uvicorn.error` at WARNING: their messages at that level are fixed texts
  (e.g. "Invalid HTTP request received."); an unhandled exception never reaches them
  because the outermost middleware answers it;
- `uvicorn.access` is a sink (NullHandler, no propagation) and the launcher also turns
  Uvicorn's access log off: Uvicorn's access line prints the raw path and query, so it
  is replaced, not filtered;
- `httpx`, `httpcore` (they log URLs at INFO) and `sqlalchemy` (SQL) at WARNING; also
  `httpx2`, `httpcore2` (TASK-030: installed in dev by the demo agent's SDK, never in the
  runtime image; Starlette's TestClient then uses `httpx2`, which logs URLs at INFO).
"""

from typing import Any

ACCESS_LOGGER = "agentguard.access"

_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"


def logging_config() -> dict[str, Any]:
    """A fresh copy every call: `logging.config` may mutate the dict it is given."""
    return {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {"plain": {"format": _FORMAT}},
        "handlers": {
            "stderr": {
                "class": "logging.StreamHandler",
                "formatter": "plain",
                "stream": "ext://sys.stderr",
            },
            "null": {"class": "logging.NullHandler"},
        },
        "loggers": {
            "agentguard": {"level": "INFO"},
            "uvicorn": {"level": "WARNING"},
            "uvicorn.error": {"level": "WARNING"},
            "uvicorn.access": {"level": "WARNING", "handlers": ["null"], "propagate": False},
            "httpx": {"level": "WARNING"},
            "httpcore": {"level": "WARNING"},
            "httpx2": {"level": "WARNING"},
            "httpcore2": {"level": "WARNING"},
            "sqlalchemy": {"level": "WARNING"},
        },
        "root": {"level": "WARNING", "handlers": ["stderr"]},
    }
