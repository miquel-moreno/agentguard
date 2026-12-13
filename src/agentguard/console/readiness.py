"""`GET /readyz`: can the console reach the gateway? (ADR-004 §7)

It asks the gateway's `/healthz` on the internal network, at most 2 s in total, with no
credential, no redirect and no proxy from the environment. The other half of `/readyz`, the
console's own database login, is `agentguard.console.store`.
"""

import asyncio
from typing import Final, Protocol

import httpx

from agentguard.correlation import get_logger

logger = get_logger(__name__)

READINESS_TIMEOUT_SECONDS: Final = 2.0


class GatewayProbe(Protocol):
    async def reachable(self) -> bool: ...


class HttpGatewayProbe:
    def __init__(self, gateway_url: str, timeout_seconds: float = READINESS_TIMEOUT_SECONDS):
        self._url = f"{gateway_url}/healthz"
        self._timeout = timeout_seconds

    async def reachable(self) -> bool:
        try:
            async with (
                asyncio.timeout(self._timeout),
                httpx.AsyncClient(
                    timeout=self._timeout, follow_redirects=False, trust_env=False
                ) as client,
            ):
                response = await client.get(self._url)
        except (httpx.HTTPError, TimeoutError) as exc:
            logger.warning("readiness check failed: %s", type(exc).__name__)
            return False
        if response.status_code != 200:
            logger.warning("readiness check failed: status %d", response.status_code)
            return False
        return True
