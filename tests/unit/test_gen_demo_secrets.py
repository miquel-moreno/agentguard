"""U4 (TASK-020, external audit M08): `scripts/gen-demo-secrets` writes a new `.env.demo`.

The script's functions are called directly (never the script itself), on files under
`tmp_path` only: mode 0600, refusal to overwrite, every secret distinct and not a
development value, AGENTGUARD_ENV=prod and AGENTGUARD_DEBUG=false, and stdout carries
the path and the variable names only, never a value.
"""

import functools
import importlib.machinery
import importlib.util
import io
import itertools
import re
import stat
from pathlib import Path
from types import ModuleType

import pytest
from pydantic import SecretStr

from agentguard import config
from agentguard.config import Settings

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "gen-demo-secrets"


@functools.cache
def _gen() -> ModuleType:
    """The script as a module, loaded when a test runs (never at import): the tests image
    carries src/, tests/ and migrations/ only, and an integration run imports this module."""
    loader = importlib.machinery.SourceFileLoader("gen_demo_secrets", str(SCRIPT))
    spec = importlib.util.spec_from_loader("gen_demo_secrets", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


SECRET_NAMES = (
    "POSTGRES_PASSWORD",
    "AGENTGUARD_GATEWAY_DB_PASSWORD",
    "AGENTGUARD_EXECUTOR_DB_PASSWORD",
    "AGENTGUARD_CONSOLE_DB_PASSWORD",
    "AGENTGUARD_EXECUTOR_TOKEN",
    "AGENTGUARD_CONSOLE_TOKEN",
)
FIXED = {
    "POSTGRES_USER": "agentguard",
    "POSTGRES_DB": "agentguard",
    "AGENTGUARD_ENV": "prod",
    "AGENTGUARD_DEBUG": "false",
}
# What bootstrap-logins accepts and a database URL can carry unescaped.
_URL_SAFE = re.compile(r"[A-Za-z0-9._~-]{16,128}")


def _parse(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        name, _, value = line.partition("=")
        assert name not in values, f"{name} twice"
        values[name] = value
    return values


def _generate(tmp_path: Path) -> tuple[Path, str, dict[str, str]]:
    target = tmp_path / ".env.demo"
    out = io.StringIO()
    assert _gen().main(["--output", str(target)], stdout=out) == 0
    return target, out.getvalue(), _parse(target)


def test_the_names() -> None:
    assert _gen().SECRET_NAMES == SECRET_NAMES
    assert dict(_gen().FIXED_VALUES) == FIXED


def test_the_file_is_mode_0600(tmp_path: Path) -> None:
    target, _out, _values = _generate(tmp_path)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_the_file_holds_every_variable_once(tmp_path: Path) -> None:
    _target, _out, values = _generate(tmp_path)
    assert set(values) == {*SECRET_NAMES, *FIXED}
    assert {name: values[name] for name in FIXED} == FIXED
    assert "AGENTGUARD_TEST_HOOKS" not in values


def test_every_secret_is_distinct_strong_and_not_a_development_value(tmp_path: Path) -> None:
    _target, _out, values = _generate(tmp_path)
    secrets = [values[name] for name in SECRET_NAMES]
    assert len(set(secrets)) == len(secrets)
    for value in secrets:
        assert _URL_SAFE.fullmatch(value)
        assert len(value) >= 43  # secrets.token_urlsafe(32)
        assert value not in config.KNOWN_DEVELOPMENT_SECRETS
        assert not value.startswith(config.DEVELOPMENT_SECRET_PREFIX)


def test_the_generated_values_pass_the_prod_check(tmp_path: Path) -> None:
    _target, _out, values = _generate(tmp_path)
    settings = Settings.model_validate(
        {
            "env": "prod",
            "executor_token": SecretStr(values["AGENTGUARD_EXECUTOR_TOKEN"]),
            "console_token": SecretStr(values["AGENTGUARD_CONSOLE_TOKEN"]),
            "database_url": "postgresql+psycopg://gateway_app:"
            f"{values['AGENTGUARD_GATEWAY_DB_PASSWORD']}@db:5432/agentguard",
            "gateway_db_password": SecretStr(values["AGENTGUARD_GATEWAY_DB_PASSWORD"]),
            "executor_db_password": SecretStr(values["AGENTGUARD_EXECUTOR_DB_PASSWORD"]),
            "console_db_password": SecretStr(values["AGENTGUARD_CONSOLE_DB_PASSWORD"]),
            "console_database_url": SecretStr(
                "postgresql+psycopg://console_app:"
                f"{values['AGENTGUARD_CONSOLE_DB_PASSWORD']}@db:5432/agentguard"
            ),
        }
    )
    config.refuse_development_secrets(settings, config.CONSOLE_DATABASE_SECRETS)
    assert config.require_console_database_url(settings) is settings.console_database_url
    config.refuse_development_secrets(settings, config.SERVICE_SECRETS)
    config.refuse_development_secrets(settings, config.LOGIN_SECRETS)
    config.refuse_development_secrets(settings, config.CONSOLE_SECRETS)
    # The console's stricter rule: exactly the form of secrets.token_urlsafe(32).
    assert config.require_console_token(settings) is settings.console_token


def test_two_runs_never_repeat_a_value(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    _t, _o, first = _generate(tmp_path / "a")
    _t, _o, second = _generate(tmp_path / "b")
    assert not {first[n] for n in SECRET_NAMES} & {second[n] for n in SECRET_NAMES}


def test_stdout_names_the_path_and_the_variables_and_no_value(tmp_path: Path) -> None:
    target, out, values = _generate(tmp_path)
    assert str(target) in out
    for name in (*SECRET_NAMES, *FIXED):
        assert name in out
    for name in SECRET_NAMES:
        assert values[name] not in out
    assert "=" not in out  # no NAME=value line at all


def test_an_existing_file_is_never_overwritten(tmp_path: Path) -> None:
    target = tmp_path / ".env.demo"
    target.write_text("KEEP=me\n", encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()

    code = _gen().main(["--output", str(target)], stdout=out, stderr=err)

    assert code != 0
    assert target.read_text(encoding="utf-8") == "KEEP=me\n"
    assert out.getvalue() == ""
    assert "refusing to overwrite" in err.getvalue()


def test_write_refuses_an_existing_file(tmp_path: Path) -> None:
    target = tmp_path / ".env.demo"
    target.write_text("", encoding="utf-8")
    with pytest.raises(FileExistsError):
        _gen().write_env_file(target, _gen().new_values())


def test_new_values_redraws_a_duplicate_or_a_development_value() -> None:
    draws = itertools.chain(
        ["same-value-" + "x" * 40, "same-value-" + "x" * 40],  # a duplicate
        ["dev-only-" + "y" * 40],  # a development value
        (f"distinct-value-{n:03d}-" + "z" * 30 for n in itertools.count()),
    )
    values = _gen().new_values(token=lambda _nbytes: next(draws))
    secrets = [values[name] for name in SECRET_NAMES]
    assert len(set(secrets)) == len(secrets)
    assert not any(v.startswith("dev-only-") for v in secrets)


def test_new_values_gives_up_on_a_broken_source() -> None:
    with pytest.raises(RuntimeError):
        _gen().new_values(token=lambda _nbytes: "constant-" + "c" * 40)


def test_the_default_output_is_the_repo_env_demo_and_it_is_git_ignored() -> None:
    assert Path(_gen().DEFAULT_OUTPUT) == SCRIPT.parents[1] / ".env.demo"
    ignored = (SCRIPT.parents[1] / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".env.demo" in ignored
