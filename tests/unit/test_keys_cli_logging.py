"""U8 (TASK-018, external audit M02): `keys issue` prints the new key once, on stdout,
and no log record at any level ever contains the key, its secret or its hash.

The CLI runs end to end (`main`) against an in-memory engine that answers its role
switch and its three statements, so the real `issue_key` builds the credential and the
audit payload. Every record of every logger is captured at DEBUG.
"""

import json
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any

import pytest

from agentguard.auth.keys import hash_key, parse_key
from agentguard.cli import keys as keys_cli
from agentguard.config import Settings
from tests.support import capture_all_logs

TENANT = uuid.UUID("00000000-0000-4000-8000-0000000000a1")
PRINCIPAL = uuid.UUID("00000000-0000-4000-8000-0000000000a2")
CREDENTIAL = uuid.UUID("00000000-0000-4000-8000-0000000000a3")


class _Result:
    def __init__(self, row: object = None, scalar: object = None) -> None:
        self._row, self._scalar = row, scalar

    def one_or_none(self) -> object:
        return self._row

    def scalar_one(self) -> object:
        return self._scalar


class FakeConnection:
    def __init__(self) -> None:
        self.credential: Mapping[str, Any] = {}
        self.audit: list[Mapping[str, Any]] = []

    def execute(self, statement: object, params: Mapping[str, Any] | None = None) -> _Result:
        sql = str(statement)
        if sql == "SET LOCAL ROLE agentguard_key_admin":  # TASK-020: the CLI's first statement
            return _Result()
        assert params is not None
        if sql.startswith("SELECT t.id AS tenant_id"):
            row = SimpleNamespace(tenant_id=TENANT, principal_id=PRINCIPAL, status="active")
            return _Result(row=row)
        if sql.startswith("INSERT INTO api_credentials"):
            self.credential = dict(params)
            return _Result(scalar=CREDENTIAL)
        if sql.startswith("INSERT INTO audit_events"):
            self.audit.append(dict(params))
            return _Result()
        raise AssertionError("unexpected statement")


class FakeEngine:
    def __init__(self, connection: FakeConnection) -> None:
        self.connection = connection

    @contextmanager
    def begin(self) -> Iterator[FakeConnection]:
        yield self.connection

    def dispose(self) -> None:
        return None


@pytest.mark.parametrize("principal", ["--agent", "--reviewer"])
def test_issue_logs_neither_the_key_nor_its_secret_nor_its_hash(
    principal: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    connection = FakeConnection()

    def engine(_settings: Settings) -> FakeEngine:
        return FakeEngine(connection)

    monkeypatch.setattr(keys_cli, "build_admin_engine", engine)
    with capture_all_logs() as logs:
        code = keys_cli.main(["issue", "--tenant", "acme", principal, "support-bot"])
    captured = capsys.readouterr()

    assert code == 0
    # Exactly one line on stdout: the key, printed once.
    lines = captured.out.splitlines()
    assert len(lines) == 1
    key = parse_key(lines[0])
    digest = hash_key(key)
    assert connection.credential["key_hash"] == digest  # the hash the database stores
    secrets = (key.value, key.secret, digest)

    assert logs.containing(*secrets) == []
    for secret in secrets:
        assert secret not in captured.err
        for row in connection.audit:
            assert secret not in json.dumps(row, default=str)
    # The stderr line names the prefix (not secret) and nothing else of the key.
    assert key.prefix in captured.err
