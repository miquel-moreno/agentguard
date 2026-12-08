"""In-memory fakes shared by DB-free unit tests."""

import uuid

from agentguard.executor.client import ExecutionResult


class UnusedExecutor:
    """ExecutorClient for apps whose tests never dispatch: any call is a test failure."""

    def execute(self, grant_id: uuid.UUID, correlation_id: uuid.UUID) -> ExecutionResult:
        raise AssertionError(f"unexpected executor call for grant {grant_id}")

    def close(self) -> None:
        return None
