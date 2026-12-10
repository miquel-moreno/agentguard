"""Offline fake gateway for the client and agent unit tests (TASK-029).

`Script` is an `httpx.MockTransport` handler that answers from a list of steps (a
response, or a factory for an exception to raise) and records every request it receives
with its exact wire bytes. Nothing here reads a file or opens a socket.
"""

import json
from collections.abc import Callable
from typing import Any

import httpx
from pydantic import SecretStr

from agentguard.client.intent import IntentClient

API_KEY_MARKER = "ag_test_agent_key_marker_" + "m" * 24
API_KEY = SecretStr(API_KEY_MARKER)
BASE_URL = "http://gateway.invalid"
REQUEST_ID = "00000000-0000-4000-8000-0000000000a1"
ORDER_ID = "0b5c1a2e-7f3d-4c8e-9a6b-2d4e6f8a0c1e"  # hex letters: case matters

Step = httpx.Response | Callable[[httpx.Request], Exception | httpx.Response]


def action(
    state: str,
    reason_code: object = "REFUND_WITHIN_AUTO_LIMIT",
    *,
    request_id: str = REQUEST_ID,
    **extra: object,
) -> dict[str, Any]:
    """A gateway action answer, as `agentguard.api.actions.action_body` builds it."""
    return {
        "id": request_id,
        "state": state,
        "decision": {
            "effect": "allow",
            "reason_code": reason_code,
            "rule_id": "refund-allow-small",
            "policy_version_id": None,
        },
        "correlation_id": request_id,
        **extra,
    }


def json_answer(status: int, document: object) -> httpx.Response:
    return httpx.Response(
        status, headers={"content-type": "application/json"}, content=json.dumps(document).encode()
    )


def problem(status: int, code: str) -> httpx.Response:
    return httpx.Response(
        status,
        headers={"content-type": "application/problem+json"},
        content=json.dumps({"status": status, "code": code}).encode(),
    )


def timeout(request: httpx.Request) -> Exception:
    return httpx.ReadTimeout("timed out", request=request)


def refused(request: httpx.Request) -> Exception:
    return httpx.ConnectError("refused", request=request)


class Script:
    """Answers from `steps` in order; the last step repeats. Records every request."""

    def __init__(self, *steps: Step) -> None:
        self.steps = list(steps)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        step = self.steps.pop(0) if len(self.steps) > 1 else self.steps[0]
        if isinstance(step, httpx.Response):
            return step
        produced = step(request)
        if isinstance(produced, httpx.Response):
            return produced
        raise produced

    @property
    def keys(self) -> list[str]:
        return [r.headers["Idempotency-Key"] for r in self.requests]

    @property
    def bodies(self) -> list[bytes]:
        return [r.content for r in self.requests]


def intent_client(script: Script, max_attempts: int = 3) -> IntentClient:
    return IntentClient(
        BASE_URL,
        API_KEY,
        transport=httpx.MockTransport(script),
        max_attempts=max_attempts,
        backoff_seconds=0.0,
        sleep=lambda _seconds: None,
    )
