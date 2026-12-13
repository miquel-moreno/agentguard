"""U6 (TASK-020, external audit M08, §7.6): compose.yaml and the demo overlay
compose.demo.yaml, parsed as YAML (PyYAML's `yaml.safe_load`; TASK-021 replaced the
TASK-020 subset reader, with the same expectations). TASK-031 (ADR-003 D6, Amendment 3):
the agent's cage.

- networks: migrate and executor on `backend` only; db there and on `console-db`; the
  gateway on `backend` and `frontend` (and, in the demo, `agent-net`); nobody else on
  `frontend`. In the demo:
  `agent-net` (internal) holds exactly the gateway, the sandbox and the egress proxy;
  `egress` (not internal) holds the egress proxy only; the sandbox is on `agent-net`
  only;
- the sandbox (TASK-031: the agent itself): the `agent` image target, non-root,
  read-only root, tmpfs /tmp, every capability dropped, no-new-privileges, `dns:
  [127.0.0.1]`, the named volume `agent-journal` at /var/lib/agent and nothing else, no
  Docker socket, no port, profile `demo`, interactive (`stdin_open`, `tty`), the
  environment exactly `SANDBOX_ENV_NAMES` (the six agent variables), the agent as
  command;
- the egress proxy: the runtime image, `python -m agentguard.demo.egress_proxy`, the
  same hardening, no port, no volume, no environment, a healthcheck that opens no
  connection;
- the journal volume is mounted in the sandbox only;
- the overlay: every secret from `${VAR:?missing}`, no default anywhere, every secret
  the base defaults overridden, AGENTGUARD_ENV=prod on app, executor and migrate,
  debug off, no AGENTGUARD_TEST_HOOKS;
- the base: AGENTGUARD_ENV=dev set explicitly on the runtime services (follow-up 4);
- TASK-039 (ADR-004 §3, Amendment 1 DR-01 and DR-10): the reviewer console. Published on
  exactly `127.0.0.1:8002`, hardened like the sandbox, on `console-front` (not internal, it
  alone), `console-gw` (internal, with the gateway and the test runner) and, since TASK-041,
  `console-db` (internal, with the database and `console-admin`), and on nothing else; the
  only database URL in its environment is its own login's, and no executor token;
- TASK-041 (ADR-004 §3, §6): `console-admin`, the account CLI. Profile `tools` only, the
  console's image and hardening, no port, on `console-db` only, with the owner URL and no
  other secret;
- TASK-040 (ADR-004 §15, DR-10): the browser tests. Profile `browser` only, in the console's
  network namespace and on no network, hardened like the console, no port, no mount, and an
  environment without a secret.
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
PROXY = "egress-proxy"
CONSOLE = "console"
CONSOLE_ADMIN = "console-admin"
BROWSER = "browser"
JOURNAL_VOLUME = "agent-journal"
# The cage (TASK-031) and the console (TASK-039): network -> (internal, members in the
# merged demo configuration).
DEMO_NETWORKS: dict[str, tuple[bool, set[str]]] = {
    "backend": (True, {"db", "migrate", "executor", "app", "tests"}),
    "frontend": (False, {"app"}),
    "agent-net": (True, {"app", SANDBOX, PROXY}),
    "egress": (False, {PROXY}),
    "console-front": (False, {CONSOLE}),
    "console-gw": (True, {CONSOLE, "app", "tests"}),
    "console-db": (True, {CONSOLE, CONSOLE_ADMIN, "db"}),
}
HARDENING_ABSENT = (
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
    "expose",
)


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
    assert services["db"]["networks"] == ["backend", "console-db"]
    assert services["migrate"]["networks"] == ["backend"]
    assert services["executor"]["networks"] == ["backend"]
    assert services["app"]["networks"] == ["backend", "frontend", "console-gw"]
    assert services[CONSOLE]["networks"] == ["console-front", "console-gw", "console-db"]
    assert services[CONSOLE_ADMIN]["networks"] == ["console-db"]
    assert services["tests"]["networks"] == ["backend", "console-gw"]
    assert services["tests"]["profiles"] == ["test"]  # never part of a running stack
    assert _base()["networks"]["backend"] == {"internal": True}
    assert _base()["networks"]["console-gw"] == {"internal": True}
    assert _base()["networks"]["console-db"] == {"internal": True}
    on_frontend = {n for n, s in services.items() if "frontend" in s.get("networks", [])}
    assert on_frontend == {"app"}


def test_the_overlay_changes_only_the_cages_networks() -> None:
    services = _services(_demo())
    assert {n for n, s in services.items() if "networks" in s} == {"app", SANDBOX, PROXY}
    assert services["app"]["networks"] == ["backend", "frontend", "console-gw", "agent-net"]
    assert services[SANDBOX]["networks"] == ["agent-net"]
    assert services[PROXY]["networks"] == ["agent-net", "egress"]
    # The base's definitions stand; the overlay adds exactly the two cage networks.
    assert _demo()["networks"] == {"agent-net": {"internal": True}, "egress": {"internal": False}}


def test_the_demo_network_membership_is_exactly_the_cage_table() -> None:
    names = set(_services(_base())) | set(_services(_demo()))
    networks = {**_base()["networks"], **_demo()["networks"]}
    assert set(networks) == set(DEMO_NETWORKS)
    for network, (internal, members) in DEMO_NETWORKS.items():
        assert (networks[network] or {}).get("internal", False) is internal, network
        on_it = {n for n in names if network in _merged(n).get("networks", [])}
        assert on_it == members, network
    for name in ("executor", "migrate"):
        assert _merged(name)["networks"] == ["backend"]
    # The database is on internal networks only, none of them the agent's.
    assert _merged("db")["networks"] == ["backend", "console-db"]
    assert all(DEMO_NETWORKS[network][0] for network in _merged("db")["networks"])
    assert set(_merged("db")["networks"]).isdisjoint(_merged(SANDBOX)["networks"])


def test_only_the_gateway_is_on_frontend_in_the_demo() -> None:
    names = set(_services(_base())) | set(_services(_demo()))
    on_frontend = {n for n in names if "frontend" in _merged(n).get("networks", [])}
    assert on_frontend == {"app"}


def test_only_the_proxy_reaches_a_non_internal_network_besides_the_gateway() -> None:
    """The sandbox has no network with internet access; only the proxy is on `egress`."""
    networks = {**_base()["networks"], **_demo()["networks"]}
    open_networks = {n for n, d in networks.items() if not (d or {}).get("internal", False)}
    assert open_networks == {"frontend", "egress", "console-front"}
    assert set(_merged(SANDBOX)["networks"]) & open_networks == set()
    assert set(_merged(PROXY)["networks"]) & open_networks == {"egress"}


def test_only_the_gateway_and_the_console_publish_a_port_each_on_loopback() -> None:
    names = set(_services(_base())) | set(_services(_demo()))
    published = {n: _merged(n)["ports"] for n in names if "ports" in _merged(n)}
    assert published == {
        "app": ["127.0.0.1:8000:8000"],
        CONSOLE: ["127.0.0.1:8002:8002"],  # DR-01: the host IP is part of the contract
    }


# --- the console (TASK-039) ---------------------------------------------------------------


def test_the_console_hardening() -> None:
    console = _merged(CONSOLE)
    assert console["build"] == {"context": ".", "target": "console"}
    assert console["user"] == "10001:10001"
    assert console["read_only"] is True
    assert console["tmpfs"] == ["/tmp"]  # noqa: S108 - the tmpfs mount under test
    assert console["cap_drop"] == ["ALL"]
    assert console["security_opt"] == ["no-new-privileges:true"]
    assert "volumes" not in console
    for absent in HARDENING_ABSENT:
        if absent != "ports":
            assert absent not in console, absent
    assert console["command"] == [
        *("python", "-m", "agentguard.serve", "console"),
        *("--host", "0.0.0.0", "--port", "8002"),  # noqa: S104 - inside the container
    ]


def test_the_console_is_on_no_network_of_the_agent_or_the_executor() -> None:
    networks = set(_merged(CONSOLE)["networks"])
    assert networks == {"console-front", "console-gw", "console-db"}
    for other in ("executor", "migrate", SANDBOX, PROXY):
        assert networks.isdisjoint(_merged(other)["networks"]), other
    assert networks & set(_merged("db")["networks"]) == {"console-db"}


def test_the_console_waits_for_the_migrations_and_its_login() -> None:
    assert _merged(CONSOLE)["depends_on"] == {
        "migrate": {"condition": "service_completed_successfully"},
        "app": {"condition": "service_started"},
    }


# --- the account CLI's container (TASK-041) -----------------------------------------------


def test_console_admin_is_a_hardened_one_shot_outside_the_stack() -> None:
    admin = _merged(CONSOLE_ADMIN)
    assert admin["build"] == {"context": ".", "target": "console"}  # it hashes passwords
    assert admin["profiles"] == ["tools"]  # never started by `up`
    assert admin["restart"] == "no"
    assert admin["user"] == "10001:10001"
    assert admin["read_only"] is True
    assert admin["tmpfs"] == ["/tmp"]  # noqa: S108 - the tmpfs mount under test
    assert admin["cap_drop"] == ["ALL"]
    assert admin["security_opt"] == ["no-new-privileges:true"]
    assert "volumes" not in admin
    for absent in HARDENING_ABSENT:
        assert absent not in admin, absent
    # Never `migrate`: an account command must not run the migrations and the seed again.
    assert admin["depends_on"] == {"db": {"condition": "service_healthy"}}
    # Started without a command it changes nothing.
    assert admin["command"] == ["python", "-m", "agentguard.cli.accounts", "--help"]
    for document in (_base(), _demo()):
        for name, service in _services(document).items():
            assert CONSOLE_ADMIN not in service.get("depends_on", {}), name


def test_console_admin_reaches_the_database_only() -> None:
    networks = set(_merged(CONSOLE_ADMIN)["networks"])
    assert networks == {"console-db"}
    for other in ("app", "executor", "migrate", SANDBOX, PROXY):
        assert networks.isdisjoint(_merged(other)["networks"]), other


def test_console_admin_has_the_owner_url_and_no_other_secret() -> None:
    environment = _merged(CONSOLE_ADMIN)["environment"]
    owner = _merged("migrate")["environment"]["AGENTGUARD_ADMIN_DATABASE_URL"]
    assert environment == {
        "AGENTGUARD_ADMIN_DATABASE_URL": owner,
        "AGENTGUARD_DEBUG": "false",
        "AGENTGUARD_ENV": "prod",
    }
    assert set(_services(_base())[CONSOLE_ADMIN]["environment"]) == set(environment)


def test_the_console_environment_is_exactly_its_own_settings() -> None:
    environment = _merged(CONSOLE)["environment"]
    assert environment == {
        "AGENTGUARD_CONSOLE_ORIGIN": "http://127.0.0.1:8002",  # the published address
        "AGENTGUARD_CONSOLE_TOKEN": "${AGENTGUARD_CONSOLE_TOKEN:?missing}",
        "AGENTGUARD_CONSOLE_GATEWAY_URL": "http://app:8000",
        # Its own login, never the owner's URL (TASK-041).
        "AGENTGUARD_CONSOLE_DATABASE_URL": (
            "postgresql+psycopg://console_app:${AGENTGUARD_CONSOLE_DB_PASSWORD:?missing}"
            "@db:5432/${POSTGRES_DB:?missing}"
        ),
        "AGENTGUARD_CONSOLE_TIMEZONE": "Europe/Madrid",
        # The defaults of the settings, in both files; prod refuses any other (TASK-042).
        "AGENTGUARD_CONSOLE_SESSION_IDLE_SECONDS": (
            "${AGENTGUARD_CONSOLE_SESSION_IDLE_SECONDS:-1800}"
        ),
        "AGENTGUARD_CONSOLE_SESSION_ABSOLUTE_SECONDS": (
            "${AGENTGUARD_CONSOLE_SESSION_ABSOLUTE_SECONDS:-28800}"
        ),
        "AGENTGUARD_DEBUG": "false",
        "AGENTGUARD_ENV": "prod",
    }
    assert set(_services(_base())[CONSOLE]["environment"]) == set(environment)


def test_the_consoles_login_password_is_where_it_is_set_and_used_only() -> None:
    for document in (_base(), _demo()):
        holders = {
            name
            for name, service in _services(document).items()
            if any(
                "AGENTGUARD_CONSOLE_DB_PASSWORD" in text
                for text in _strings(service.get("environment", {}))
            )
        }
        assert holders - {"tests"} == {"migrate", CONSOLE}


@pytest.mark.parametrize("script", ["console-browser", "regression-proof-db"])
def test_the_scripts_unset_every_variable_the_base_interpolates(script: str) -> None:
    """Both scripts promise compose.yaml's development defaults, whatever the shell has."""
    text = (ROOT / "scripts" / script).read_text(encoding="utf-8")
    [listed] = re.findall(r"^COMPOSE_VARIABLES=\(([^)]*)\)", text, flags=re.M)
    used = {reference.split(":", 1)[0] for reference in _REFERENCE.findall(_base_text())}
    assert set(listed.split()) == {name for name in used if name.isupper()}


def test_the_console_and_the_gateway_share_the_token() -> None:
    for document in (_base(), _demo()):
        services = _services(document)
        token = services["app"]["environment"]["AGENTGUARD_CONSOLE_TOKEN"]
        assert services[CONSOLE]["environment"]["AGENTGUARD_CONSOLE_TOKEN"] == token
        holders = {
            name
            for name, service in services.items()
            if "AGENTGUARD_CONSOLE_TOKEN" in service.get("environment", {})
        }
        assert holders == {"app", CONSOLE}


def test_the_console_and_the_gateway_have_the_same_session_durations() -> None:
    for name in ("IDLE", "ABSOLUTE"):
        variable = f"AGENTGUARD_CONSOLE_SESSION_{name}_SECONDS"
        found = {
            service: definition["environment"][variable]
            for service, definition in _services(_base()).items()
            if variable in definition.get("environment", {})
        }
        assert set(found) == {"app", CONSOLE}
        assert len(set(found.values())) == 1


def test_the_console_healthcheck_is_liveness_with_the_configured_host() -> None:
    test = _merged(CONSOLE)["healthcheck"]["test"]
    assert test[:3] == ["CMD", "python", "-c"]
    [code] = test[3:]
    assert "http://127.0.0.1:8002/healthz" in code
    assert "AGENTGUARD_CONSOLE_ORIGIN" in code and "'Host'" in code


def test_the_test_runner_waits_for_the_console() -> None:
    assert _services(_base())["tests"]["depends_on"][CONSOLE] == {"condition": "service_healthy"}


# --- the browser tests (TASK-040) ---------------------------------------------------------


def test_the_browser_service_never_starts_with_the_stack() -> None:
    assert _merged(BROWSER)["profiles"] == ["browser"]
    for document in (_base(), _demo()):
        for name, service in _services(document).items():
            assert BROWSER not in service.get("depends_on", {}), name
    assert BROWSER not in _services(_demo())


def test_the_browser_shares_the_consoles_namespace_and_has_no_network_of_its_own() -> None:
    browser = _merged(BROWSER)
    assert browser["network_mode"] == f"service:{CONSOLE}"  # never `host`
    assert browser["depends_on"] == {CONSOLE: {"condition": "service_healthy"}}
    for absent in ("networks", "ports", "expose", "extra_hosts", "dns"):
        assert absent not in browser, absent
    # The published address of the console is the same with the harness in the file.
    assert _merged(CONSOLE)["ports"] == ["127.0.0.1:8002:8002"]


def test_the_browser_hardening() -> None:
    browser = _merged(BROWSER)
    assert browser["build"] == {"context": ".", "target": "browser"}
    assert browser["user"] == "10001:10001"
    assert browser["read_only"] is True
    assert browser["tmpfs"] == ["/tmp"]  # noqa: S108 - the tmpfs mount under test
    assert browser["cap_drop"] == ["ALL"]
    # No custom seccomp profile: Docker's default applies (Tech Lead decision, TASK-040).
    assert browser["security_opt"] == ["no-new-privileges:true"]
    assert "volumes" not in browser  # scripts/console-browser adds /out on its command line
    for absent in HARDENING_ABSENT:
        if absent != "network_mode":
            assert absent not in browser, absent
    assert browser["command"] == ["pytest", "-p", "no:cacheprovider", "tests/browser"]


def test_the_browser_environment_has_no_secret() -> None:
    assert _merged(BROWSER)["environment"] == {
        "HOME": "/tmp",  # noqa: S108 - the only writable folder of the container
        "AGENTGUARD_BROWSER_OUT": "/out",
    }


# --- the sandbox --------------------------------------------------------------------------


def _assert_caged(service: dict[str, Any]) -> None:
    assert service["user"] == "10001:10001"
    assert service["read_only"] is True
    assert service["tmpfs"] == ["/tmp"]  # noqa: S108 - the tmpfs mount under test
    assert service["cap_drop"] == ["ALL"]
    assert service["security_opt"] == ["no-new-privileges:true"]
    assert service["profiles"] == ["demo"]
    assert service["restart"] == "no"
    for absent in HARDENING_ABSENT:
        assert absent not in service, absent


def test_the_sandbox_hardening() -> None:
    sandbox = _services(_demo())[SANDBOX]
    # TASK-031: the agent image; the probe runs in exactly this configuration.
    assert sandbox["build"] == {"context": ".", "target": "agent"}
    assert _services(_base())["app"]["build"] == {"context": ".", "target": "runtime"}
    _assert_caged(sandbox)
    assert sandbox["command"] == ["python", "-m", "agentguard_agent"]
    assert sandbox["dns"] == ["127.0.0.1"]  # external names fail (ADR-003 Amendment 1)
    assert sandbox["stdin_open"] is True and sandbox["tty"] is True
    assert sandbox["volumes"] == [f"{JOURNAL_VOLUME}:/var/lib/agent"]
    assert sandbox["depends_on"] == {
        "app": {"condition": "service_started"},
        PROXY: {"condition": "service_healthy"},
    }


def test_the_sandbox_environment_is_exactly_the_six_agent_variables() -> None:
    environment = _services(_demo())[SANDBOX]["environment"]
    assert tuple(environment) == SANDBOX_ENV_NAMES
    assert environment == {
        "AGENTGUARD_GATEWAY_URL": "http://app:8000",
        "AGENTGUARD_AGENT_KEY": "${AGENTGUARD_AGENT_KEY:?missing}",
        "ANTHROPIC_API_KEY": "${ANTHROPIC_API_KEY:?missing}",
        "AGENTGUARD_AGENT_MODEL": "claude-haiku-5-5",
        "AGENTGUARD_EGRESS_PROXY_URL": "http://egress-proxy:3128",
        "AGENTGUARD_AGENT_JOURNAL": "/var/lib/agent/agent-journal.sqlite3",
    }
    assert not set(environment) & set(FORBIDDEN_ENV_NAMES)


def test_the_egress_proxy_hardening() -> None:
    proxy = _services(_demo())[PROXY]
    assert proxy["build"] == {"context": ".", "target": "runtime"}
    _assert_caged(proxy)
    assert proxy["command"] == ["python", "-m", "agentguard.demo.egress_proxy"]
    for absent in ("volumes", "environment", "dns", "stdin_open", "tty", "depends_on"):
        assert absent not in proxy, absent


def test_the_egress_proxy_healthcheck_opens_no_connection() -> None:
    """It reads the listening socket from /proc/net/tcp (0.0.0.0:3128 = 00000000:0C38,
    state 0A): a connect would be logged as a request on every interval."""
    test = _services(_demo())[PROXY]["healthcheck"]["test"]
    assert test[:3] == ["CMD", "python", "-c"]
    [code] = test[3:]
    assert "/proc/net/tcp" in code and "00000000:0C38" in code and "'0A'" in code
    assert "socket" not in code and "connect" not in code


def test_the_journal_volume_is_mounted_in_the_sandbox_only() -> None:
    assert _demo()["volumes"] == {JOURNAL_VOLUME: {}}
    assert "volumes" not in _base() or JOURNAL_VOLUME not in _base()["volumes"]
    names = set(_services(_base())) | set(_services(_demo()))
    mounting = {
        n
        for n in names
        if any(str(v).split(":")[0] == JOURNAL_VOLUME for v in _merged(n).get("volumes", []))
    }
    assert mounting == {SANDBOX}
    assert JOURNAL_VOLUME not in _base_text()


def test_the_volume_is_writable_by_the_agent_through_the_image() -> None:
    """The mechanism (no root, no capability at run time): the agent image creates
    /var/lib/agent owned by 10001, and Docker copies a mount point's ownership and mode
    into a new, empty named volume on its first mount."""
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    agent_stage = dockerfile.split("FROM base AS agent", 1)[1].split("\nFROM ", 1)[0]
    assert "RUN install -d -o app -g app -m 0700 /var/lib/agent" in agent_stage
    assert agent_stage.index("install -d") < agent_stage.index("USER app")
    sandbox = _services(_demo())[SANDBOX]
    assert not any(":ro" in str(v) or "nocopy" in str(v) for v in sandbox["volumes"])


def test_no_service_mounts_the_docker_socket_or_runs_privileged() -> None:
    assert "docker.sock" not in _base_text() and "docker.sock" not in _demo_text()
    for document in (_base(), _demo()):
        for name, service in _services(document).items():
            for key in ("privileged", "cap_add"):
                assert key not in service, (name, key)
            # Only the browser tests have one, and it is another container's, not the host's.
            expected = f"service:{CONSOLE}" if name == BROWSER else None
            assert service.get("network_mode") == expected, name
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
        "AGENTGUARD_CONSOLE_DB_PASSWORD",
        "AGENTGUARD_EXECUTOR_TOKEN",
        "AGENTGUARD_CONSOLE_TOKEN",
        "AGENTGUARD_AGENT_KEY",
        "ANTHROPIC_API_KEY",
    ],
)
def test_every_secret_comes_from_the_env_file(variable: str) -> None:
    assert f"${{{variable}:?missing}}" in _demo_text()


@pytest.mark.parametrize("name", ["db", "migrate", "executor", "app", "console", "console-admin"])
def test_no_base_secret_default_survives_the_merge(name: str) -> None:
    merged = _merged(name)
    for value in _strings(merged.get("environment", {})):
        for reference in _REFERENCE.findall(value):
            variable = reference.split(":", 1)[0]
            if _SECRET_VARIABLE.search(variable):
                assert ":?" in reference, (name, variable)


# --- environment --------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["app", "executor", "migrate", "console", "console-admin"])
def test_the_overlay_runs_prod(name: str) -> None:
    assert _services(_demo())[name]["environment"]["AGENTGUARD_ENV"] == "prod"


@pytest.mark.parametrize("name", ["app", "executor", "console"])
def test_the_overlay_keeps_debug_off(name: str) -> None:
    assert _merged(name)["environment"]["AGENTGUARD_DEBUG"] == "false"


@pytest.mark.parametrize("name", ["app", "executor", "console"])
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
