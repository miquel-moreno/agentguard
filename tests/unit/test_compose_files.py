"""U6 (TASK-020, external audit M08, §7.6): compose.yaml and the demo overlay
compose.demo.yaml, parsed as YAML (PyYAML's `yaml.safe_load`; TASK-021 replaced the
TASK-020 subset reader, with the same expectations).

- networks: db, migrate and executor on `backend` only; the gateway on `backend` and
  `frontend`; the agent sandbox on `frontend` only; nobody else on `frontend`;
- the sandbox: same runtime image, non-root, read-only root, tmpfs /tmp, every
  capability dropped, no-new-privileges, no volume, no Docker socket, no port, profile
  `demo`, environment exactly the gateway URL and its agent key, the probe as command;
- the overlay: every secret from `${VAR:?missing}`, no default anywhere, every secret
  the base defaults overridden, AGENTGUARD_ENV=prod on app, executor and migrate,
  debug off, no AGENTGUARD_TEST_HOOKS;
- the base: AGENTGUARD_ENV=dev set explicitly on the runtime services (follow-up 4).
"""

import functools
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentguard.demo.isolation_probe import FORBIDDEN_ENV_NAMES, SANDBOX_ENV_NAMES

ROOT = Path(__file__).resolve().parents[2]
SANDBOX = "agent-sandbox"


# The compose files are read when a test runs, never at import: the tests image carries
# src/, tests/ and migrations/ only, and an integration run imports this module too.
@functools.cache
def _base_text() -> str:
    return (ROOT / "compose.yaml").read_text(encoding="utf-8")


@functools.cache
def _demo_text() -> str:
    return (ROOT / "compose.demo.yaml").read_text(encoding="utf-8")


def _load(text: str) -> dict[str, Any]:
    document = yaml.safe_load(text)
    assert isinstance(document, dict)
    return document


def _base() -> dict[str, Any]:
    return _load(_base_text())


def _demo() -> dict[str, Any]:
    return _load(_demo_text())


_REFERENCE = re.compile(r"\$\{([^}]*)\}")
_REQUIRED = re.compile(r"([A-Z][A-Z0-9_]*):\?[^}]+")
_SECRET_VARIABLE = re.compile(r"PASSWORD|TOKEN|KEY")


def _services(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    services = document["services"]
    assert isinstance(services, dict)
    return services


def _merged(name: str) -> dict[str, Any]:
    """The service as Compose merges the overlay onto the base (mappings key by key)."""
    base = dict(_services(_base()).get(name, {}))
    overlay = _services(_demo()).get(name, {})
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            base[key] = {**base[key], **value}
        else:
            base[key] = value
    return base


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for item in value.values() for s in _strings(item)]
    if isinstance(value, list):
        return [s for item in value for s in _strings(item)]
    return []


# --- networks -----------------------------------------------------------------------------


def test_base_networks() -> None:
    services = _services(_base())
    assert services["db"]["networks"] == ["backend"]
    assert services["migrate"]["networks"] == ["backend"]
    assert services["executor"]["networks"] == ["backend"]
    assert services["app"]["networks"] == ["backend", "frontend"]
    assert _base()["networks"]["backend"] == {"internal": True}
    on_frontend = {n for n, s in services.items() if "frontend" in s.get("networks", [])}
    assert on_frontend == {"app"}


def test_the_overlay_changes_no_network_but_the_sandboxs() -> None:
    services = _services(_demo())
    assert {n for n, s in services.items() if "networks" in s} == {SANDBOX}
    assert services[SANDBOX]["networks"] == ["frontend"]
    assert "networks" not in _demo()  # the base's network definitions stand


def test_only_the_gateway_and_the_sandbox_are_on_frontend_in_the_demo() -> None:
    names = set(_services(_base())) | set(_services(_demo()))
    on_frontend = {n for n in names if "frontend" in _merged(n).get("networks", [])}
    assert on_frontend == {"app", SANDBOX}
    for name in ("db", "executor"):
        assert _merged(name)["networks"] == ["backend"]


def test_nothing_publishes_a_port_but_the_gateway_on_loopback() -> None:
    names = set(_services(_base())) | set(_services(_demo()))
    published = {n: _merged(n)["ports"] for n in names if "ports" in _merged(n)}
    assert published == {"app": ["127.0.0.1:8000:8000"]}


# --- the sandbox --------------------------------------------------------------------------


def test_the_sandbox_hardening() -> None:
    sandbox = _services(_demo())[SANDBOX]
    assert (
        sandbox["build"]
        == _services(_base())["app"]["build"]
        == {
            "context": ".",
            "target": "runtime",
        }
    )
    assert sandbox["user"] == "10001:10001"
    assert sandbox["read_only"] is True
    assert sandbox["tmpfs"] == ["/tmp"]  # noqa: S108 - the tmpfs mount under test
    assert sandbox["cap_drop"] == ["ALL"]
    assert sandbox["security_opt"] == ["no-new-privileges:true"]
    assert sandbox["profiles"] == ["demo"]
    assert sandbox["command"] == ["python", "-m", "agentguard.demo.isolation_probe"]
    for absent in (
        "volumes",
        "ports",
        "privileged",
        "cap_add",
        "devices",
        "network_mode",
        "pid",
        "ipc",
        "env_file",
        "extra_hosts",
        "secrets",
    ):
        assert absent not in sandbox, absent


def test_the_sandbox_environment_is_exactly_the_gateway_url_and_its_agent_key() -> None:
    environment = _services(_demo())[SANDBOX]["environment"]
    assert tuple(environment) == SANDBOX_ENV_NAMES
    assert environment == {
        "AGENTGUARD_GATEWAY_URL": "http://app:8000",
        "AGENTGUARD_AGENT_KEY": "${AGENTGUARD_AGENT_KEY:?missing}",
    }
    assert not set(environment) & set(FORBIDDEN_ENV_NAMES)


def test_no_service_mounts_the_docker_socket_or_runs_privileged() -> None:
    assert "docker.sock" not in _base_text() and "docker.sock" not in _demo_text()
    for document in (_base(), _demo()):
        for name, service in _services(document).items():
            for key in ("privileged", "cap_add", "network_mode"):
                assert key not in service, (name, key)
            assert all(not v.startswith(("/", ".")) for v in service.get("volumes", [])), name


# --- secrets in the overlay ---------------------------------------------------------------


def test_every_reference_in_the_overlay_is_required() -> None:
    references = _REFERENCE.findall(_demo_text())
    assert references
    for reference in references:
        assert _REQUIRED.fullmatch(reference), reference
    assert ":-" not in _demo_text()  # no default of any kind


@pytest.mark.parametrize(
    "variable",
    [
        "POSTGRES_PASSWORD",
        "AGENTGUARD_GATEWAY_DB_PASSWORD",
        "AGENTGUARD_EXECUTOR_DB_PASSWORD",
        "AGENTGUARD_EXECUTOR_TOKEN",
        "AGENTGUARD_AGENT_KEY",
    ],
)
def test_every_secret_comes_from_the_env_file(variable: str) -> None:
    assert f"${{{variable}:?missing}}" in _demo_text()


@pytest.mark.parametrize("name", ["db", "migrate", "executor", "app"])
def test_no_base_secret_default_survives_the_merge(name: str) -> None:
    merged = _merged(name)
    for value in _strings(merged.get("environment", {})):
        for reference in _REFERENCE.findall(value):
            variable = reference.split(":", 1)[0]
            if _SECRET_VARIABLE.search(variable):
                assert ":?" in reference, (name, variable)


# --- environment --------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["app", "executor", "migrate"])
def test_the_overlay_runs_prod(name: str) -> None:
    assert _services(_demo())[name]["environment"]["AGENTGUARD_ENV"] == "prod"


@pytest.mark.parametrize("name", ["app", "executor"])
def test_the_overlay_keeps_debug_off(name: str) -> None:
    assert _merged(name)["environment"]["AGENTGUARD_DEBUG"] == "false"


@pytest.mark.parametrize("name", ["app", "executor"])
def test_the_base_runtime_services_run_dev_explicitly(name: str) -> None:
    assert _services(_base())[name]["environment"]["AGENTGUARD_ENV"] == "dev"


# --- the build context (TASK-021 follow-up) -----------------------------------------------


@functools.cache
def _dockerignore() -> list[str]:
    text = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    return [line.strip() for line in text.splitlines() if line.strip()]


@pytest.mark.parametrize(
    "pattern",
    [".env", ".env.*", ".env.local", "**/.env", "**/.env.local", ".github/", "REPORT_TASK-*.md"],
)
def test_the_build_context_excludes_secrets_ci_and_reports(pattern: str) -> None:
    # .env.demo (generated secrets) and any other .env.* never reach the Docker daemon.
    assert pattern in _dockerignore()


def test_no_test_hooks_in_the_overlay() -> None:
    assert "AGENTGUARD_TEST_HOOKS" not in _demo_text()
    for name in set(_services(_base())) | set(_services(_demo())):
        if name == "tests":
            continue
        assert "AGENTGUARD_TEST_HOOKS" not in _merged(name).get("environment", {}), name
