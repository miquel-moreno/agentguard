"""Launcher of both services on Uvicorn, with the shared log configuration (TASK-018).

    python -m agentguard.serve gateway --host 0.0.0.0 --port 8000
    python -m agentguard.serve executor --host 0.0.0.0 --port 8001

It replaces the `uvicorn` CLI in every runtime command (compose, Dockerfile): the CLI
cannot take a dict log config and enables Uvicorn's access log, which prints the raw
path and query. Here Uvicorn runs with `agentguard.logging_config.logging_config()` and
`access_log=False`; the apps write their own access line (method, route template,
status, duration, correlation id; `agentguard.api.correlation`).

The app is built before the server starts. A configuration the app refuses
(`ConfigurationError`: missing executor token, test hooks or debug outside their
environment) or settings that fail validation end the process with exit code 2 and one
line on stderr: the fixed message, or the names of the invalid settings, never their
values and never a traceback.
"""

import argparse
import sys
from collections.abc import Callable, Sequence

import uvicorn
from pydantic import ValidationError
from starlette.types import ASGIApp

from agentguard.config import ConfigurationError
from agentguard.executor.main import create_app as create_executor_app
from agentguard.logging_config import logging_config
from agentguard.main import create_app as create_gateway_app

EXIT_CONFIGURATION = 2

APPS: dict[str, Callable[[], ASGIApp]] = {
    "gateway": create_gateway_app,
    "executor": create_executor_app,
}


def server_config(app: ASGIApp, *, host: str, port: int) -> uvicorn.Config:
    """The production server settings. Building it applies the dict config."""
    return uvicorn.Config(app, host=host, port=port, log_config=logging_config(), access_log=False)


def _run(config: uvicorn.Config) -> None:
    uvicorn.Server(config).run()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m agentguard.serve")
    parser.add_argument("app", choices=sorted(APPS), help="which service to run")
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", required=True, type=int)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        app = APPS[args.app]()
    except ConfigurationError as error:
        # ConfigurationError messages are fixed texts that never contain a value.
        print(f"error: {error}", file=sys.stderr)
        return EXIT_CONFIGURATION
    except ValidationError as error:
        names = sorted({".".join(str(part) for part in e["loc"]) for e in error.errors()})
        print(f"error: invalid settings: {', '.join(names)}", file=sys.stderr)
        return EXIT_CONFIGURATION
    _run(server_config(app, host=args.host, port=args.port))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
