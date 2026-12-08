"""DB-free tests: policy lock keys, executor token setting, bootstrap-logins validation.

What PostgreSQL does with the locks and the logins is covered by the owner-run
integration tests (tests/integration/test_execution.py).
"""

import uuid

import pytest
from pydantic import SecretStr

from agentguard.cli import db as db_cli
from agentguard.cli.db import (
    EXECUTOR_LOGIN,
    GATEWAY_LOGIN,
    BootstrapError,
    required_passwords,
)
from agentguard.config import ConfigurationError, Settings, require_executor_token
from agentguard.persistence import locks
from agentguard.persistence.locks import POLICY_LOCK_NAMESPACE, policy_lock_key

INT4 = range(-(2**31), 2**31)


def test_namespace_and_keys_fit_int4() -> None:
    assert POLICY_LOCK_NAMESPACE in INT4
    for _ in range(200):
        assert policy_lock_key(uuid.uuid4()) in INT4


def test_lock_key_is_deterministic_and_version_specific() -> None:
    first = uuid.UUID("12345678-0000-4000-8000-000000000000")
    assert policy_lock_key(first) == 0x12345678
    assert policy_lock_key(uuid.UUID("ffffffff-0000-4000-8000-000000000000")) == -1
    assert policy_lock_key(first) == policy_lock_key(uuid.UUID(str(first)))


def test_locks_are_transaction_scoped() -> None:
    # Transaction-level locks are released by commit/rollback, never leaked by a pool.
    assert "pg_advisory_xact_lock_shared(" in str(locks._LOCK_SHARED)
    assert "pg_advisory_xact_lock(" in str(locks._LOCK_EXCLUSIVE)


# --- executor token -----------------------------------------------------------------------


def test_executor_token_is_required_and_never_echoed() -> None:
    short = "s" * 31
    for value in (None, SecretStr(short)):
        with pytest.raises(ConfigurationError) as excinfo:
            require_executor_token(Settings(executor_token=value))
        assert short not in str(excinfo.value)
    token = SecretStr("t" * 32)
    assert require_executor_token(Settings(executor_token=token)) == token


def test_settings_repr_hides_secrets() -> None:
    secret = "do-not-print-" + "x" * 32
    settings = Settings(
        executor_token=SecretStr(secret),
        gateway_db_password=SecretStr(secret),
        executor_db_password=SecretStr(secret),
    )
    assert secret not in repr(settings)
    assert secret not in str(settings)


# --- bootstrap-logins ---------------------------------------------------------------------

GOOD = "dev-only-not-a-secret-0123"


def _settings(gateway: str | None, executor: str | None) -> Settings:
    return Settings(
        gateway_db_password=None if gateway is None else SecretStr(gateway),
        executor_db_password=None if executor is None else SecretStr(executor),
    )


def test_logins_are_the_fixed_service_users() -> None:
    assert (GATEWAY_LOGIN.name, GATEWAY_LOGIN.group) == ("gateway_app", "agentguard_gateway")
    assert (EXECUTOR_LOGIN.name, EXECUTOR_LOGIN.group) == ("executor_app", "agentguard_executor")


def test_required_passwords_returns_both() -> None:
    passwords = required_passwords(_settings(GOOD, GOOD + "x"))
    assert {k: v.get_secret_value() for k, v in passwords.items()} == {
        "gateway_app": GOOD,
        "executor_app": GOOD + "x",
    }


@pytest.mark.parametrize(
    ("gateway", "executor", "env_var"),
    [
        (None, GOOD, "AGENTGUARD_GATEWAY_DB_PASSWORD"),
        (GOOD, None, "AGENTGUARD_EXECUTOR_DB_PASSWORD"),
        ("short-pw", GOOD, "AGENTGUARD_GATEWAY_DB_PASSWORD"),
        (GOOD, "has space in the password", "AGENTGUARD_EXECUTOR_DB_PASSWORD"),
        (GOOD, "quote'in-the-password-123", "AGENTGUARD_EXECUTOR_DB_PASSWORD"),
        ("p@ss:word/with-url-chars", GOOD, "AGENTGUARD_GATEWAY_DB_PASSWORD"),
        ("x" * 129, GOOD, "AGENTGUARD_GATEWAY_DB_PASSWORD"),
    ],
)
def test_unusable_password_is_refused_without_echoing_it(
    gateway: str | None, executor: str | None, env_var: str
) -> None:
    with pytest.raises(BootstrapError) as excinfo:
        required_passwords(_settings(gateway, executor))
    message = str(excinfo.value)
    assert env_var in message
    for value in (gateway, executor):
        if value is not None:
            assert value not in message


def test_main_without_passwords_fails_before_connecting(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("AGENTGUARD_GATEWAY_DB_PASSWORD", raising=False)
    monkeypatch.delenv("AGENTGUARD_EXECUTOR_DB_PASSWORD", raising=False)

    def no_engine(_settings: Settings) -> None:
        raise AssertionError("must not connect without passwords")

    monkeypatch.setattr(db_cli, "build_admin_engine", no_engine)

    assert db_cli.main(["bootstrap-logins"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "AGENTGUARD_GATEWAY_DB_PASSWORD" in captured.err


def test_verifier_pattern_accepts_only_scram_verifiers() -> None:
    pattern = db_cli._SCRAM_VERIFIER
    sample = "SCRAM-SHA-256$4096:c2FsdHNhbHRzYWx0$c3RvcmVka2V5PQ==:c2VydmVya2V5PQ=="
    assert pattern.fullmatch(sample)
    for bad in ("md5abc", sample + "'; DROP ROLE x; --", "plain-password", sample + "\n"):
        assert pattern.fullmatch(bad) is None
