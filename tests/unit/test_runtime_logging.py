"""Runtime logging (TASK-018, external audit M02): one shared dict config for both apps,
Uvicorn's access log replaced by ours, runtime commands that use it, and a DB-free run of
both apps on a real Uvicorn server (the owner-run I1 repeats it against PostgreSQL).
"""

import io
import json
import logging
import logging.config
import re
import sys
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from agentguard import serve
from agentguard.db import get_database_probe
from agentguard.executor.main import get_execution_store
from agentguard.logging_config import ACCESS_LOGGER, logging_config
from tests.realserver import RunningServer, preserved_logging, raw_request, real_server
from tests.unit.test_sanitized_logs import (
    BOOM,
    EXECUTOR_PROBES,
    GATEWAY_PROBES,
    MARKERS,
    TOKEN,
    Probe,
    _executor,
    _gateway,
    _raise_boom,
)

ROOT = Path(__file__).resolve().parents[2]
TRACEBACK_TEXT = ("Traceback", 'File "')


# --- the shared configuration -------------------------------------------------------------


def test_logging_config_is_one_stderr_handler_with_fixed_levels() -> None:
    config = logging_config()
    assert config["version"] == 1
    assert config["disable_existing_loggers"] is False
    assert config["root"] == {"level": "WARNING", "handlers": ["stderr"]}
    assert config["handlers"]["stderr"]["class"] == "logging.StreamHandler"
    assert config["handlers"]["stderr"]["stream"] == "ext://sys.stderr"
    loggers = config["loggers"]
    assert loggers["agentguard"]["level"] == "INFO"
    for name in ("uvicorn", "uvicorn.error"):
        assert loggers[name]["level"] == "WARNING"
    # Uvicorn's access logger is a sink: never printed, never propagated.
    assert loggers["uvicorn.access"]["handlers"] == ["null"]
    assert loggers["uvicorn.access"]["propagate"] is False
    assert config["handlers"]["null"]["class"] == "logging.NullHandler"
    # Third-party loggers that could print URLs or SQL stay at WARNING.
    # httpx2/httpcore2 (TASK-030): the demo agent's SDK installs them in dev, and
    # Starlette's TestClient then uses httpx2, which logs the URL with its query at INFO.
    for name in ("httpx", "httpcore", "httpx2", "httpcore2", "sqlalchemy"):
        assert loggers[name]["level"] == "WARNING"
    assert ACCESS_LOGGER == "agentguard.access"
    # A fresh copy every time: logging.config may mutate what it is given.
    assert logging_config() == config and logging_config() is not config


def test_server_config_uses_the_shared_config_without_uvicorns_access_log() -> None:
    with preserved_logging():  # building a uvicorn.Config applies the dict config
        config = serve.server_config(FastAPI(), host="127.0.0.1", port=8000)
    assert config.access_log is False
    # TASK-039: no service trusts a forwarded header.
    assert config.proxy_headers is False and config.forwarded_allow_ips == ""
    assert config.log_config == logging_config()
    assert (config.host, config.port) == ("127.0.0.1", 8000)


def test_the_applied_config_prints_only_what_it_should() -> None:
    printed = io.StringIO()
    with preserved_logging():
        logging.config.dictConfig(logging_config())
        [handler] = logging.getLogger().handlers
        assert isinstance(handler, logging.StreamHandler)
        assert handler.stream is sys.stderr
        handler.setStream(printed)
        logging.getLogger("agentguard.probe").info("AG_VISIBLE_INFO")
        logging.getLogger("agentguard.probe").debug("AG_HIDDEN_DEBUG")
        logging.getLogger("uvicorn.error").info("AG_HIDDEN_UVICORN_INFO")
        logging.getLogger("uvicorn.error").warning("AG_VISIBLE_UVICORN_WARNING")
        logging.getLogger("uvicorn.access").critical("AG_HIDDEN_ACCESS")
        logging.getLogger("httpx").info("AG_HIDDEN_HTTPX")
        logging.getLogger("sqlalchemy.engine.Engine").info("AG_HIDDEN_SQL")
    text = printed.getvalue()
    assert "AG_VISIBLE_INFO" in text
    assert "AG_VISIBLE_UVICORN_WARNING" in text
    assert "AG_HIDDEN" not in text


# --- runtime commands -----------------------------------------------------------------------


def _service_block(compose: str, name: str) -> str:
    match = re.search(rf"^  {name}:\n((?:    .*\n|\n)+)", compose, flags=re.MULTILINE)
    assert match is not None, name
    return match.group(1)


def test_compose_runs_every_app_through_the_launcher_with_debug_off() -> None:
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    expected = {
        "app": '["python", "-m", "agentguard.serve", "gateway", "--host", "0.0.0.0", '
        '"--port", "8000"]',
        "executor": '["python", "-m", "agentguard.serve", "executor", "--host", "0.0.0.0", '
        '"--port", "8001"]',
        "console": '["python", "-m", "agentguard.serve", "console", "--host", "0.0.0.0", '
        '"--port", "8002"]',
    }
    assert set(serve.APPS) == {"gateway", "executor", "console"}
    for name, command in expected.items():
        block = _service_block(compose, name)
        assert f"command: {command}" in block, name
        assert 'AGENTGUARD_DEBUG: "false"' in block, name


@pytest.mark.parametrize("name", ["compose.yaml", "Dockerfile", "Makefile"])
def test_no_runtime_command_starts_uvicorns_cli(name: str) -> None:
    # The uvicorn CLI would bring its own access log and log config.
    text = (ROOT / name).read_text(encoding="utf-8")
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        assert '"uvicorn"' not in line and not re.search(r"(^|\s)uvicorn\s", line), line


def test_dockerfile_runtime_cmd_is_the_launcher() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert (
        'CMD ["python", "-m", "agentguard.serve", "gateway", "--host", "0.0.0.0", '
        '"--port", "8000"]' in dockerfile
    )


# --- the launcher ---------------------------------------------------------------------------


def test_launcher_refuses_an_unusable_configuration_without_a_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("AGENTGUARD_EXECUTOR_TOKEN", raising=False)
    started: list[object] = []
    monkeypatch.setattr(serve, "_run", started.append)
    assert serve.main(["executor", "--host", "127.0.0.1", "--port", "8001"]) == 2
    assert started == []
    err = capsys.readouterr().err
    assert "AGENTGUARD_EXECUTOR_TOKEN must be set" in err
    assert not any(t in err for t in TRACEBACK_TEXT)


def test_launcher_reports_invalid_settings_by_field_name_only(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AGENTGUARD_APPROVAL_TTL_SECONDS", "AGSENTINEL_SETTING")
    started: list[object] = []
    monkeypatch.setattr(serve, "_run", started.append)
    assert serve.main(["gateway", "--host", "127.0.0.1", "--port", "8000"]) == 2
    assert started == []
    err = capsys.readouterr().err
    assert "approval_ttl_seconds" in err
    assert "AGSENTINEL_SETTING" not in err
    assert not any(t in err for t in TRACEBACK_TEXT)


def test_launcher_refuses_debug_in_prod(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AGENTGUARD_DEBUG", "true")
    monkeypatch.setenv("AGENTGUARD_ENV", "prod")
    monkeypatch.setenv("AGENTGUARD_EXECUTOR_TOKEN", TOKEN)
    started: list[object] = []
    monkeypatch.setattr(serve, "_run", started.append)
    assert serve.main(["gateway", "--host", "127.0.0.1", "--port", "8000"]) == 2
    assert started == []
    assert "AGENTGUARD_DEBUG=true is only allowed" in capsys.readouterr().err


# --- both apps on a real Uvicorn server (DB-free) -------------------------------------------


def _send(client: httpx.Client, probe: Probe, authorization: str) -> httpx.Response:
    headers = dict(probe.headers)
    if probe.authenticated:
        headers.setdefault("Authorization", authorization)
    return client.request(probe.method, probe.path, headers=headers, content=probe.content)


def _assert_nothing_leaked(server: RunningServer, capfd: pytest.CaptureFixture[str]) -> None:
    captured = capfd.readouterr()
    for text in (server.everything(), captured.out, captured.err):
        for marker in MARKERS:
            assert marker not in text, marker
        for needle in TRACEBACK_TEXT:
            assert needle not in text, needle


def _access_routes(server: RunningServer) -> list[tuple[str, str, int]]:
    return [
        (r.__dict__["http_method"], r.__dict__["route"], r.__dict__["status_code"])
        for r in server.records.named(ACCESS_LOGGER)
    ]


def test_gateway_on_real_uvicorn_logs_no_request_data(capfd: pytest.CaptureFixture[str]) -> None:
    gateway = _gateway()
    with real_server(gateway.app) as server:
        with httpx.Client(base_url=server.base_url) as client:
            for probe in GATEWAY_PROBES:
                response = _send(client, probe, f"Bearer {gateway.key.value}")
                assert response.status_code == probe.status, probe.name
                assert not any(m in response.text for m in MARKERS)
            gateway.app.dependency_overrides[get_database_probe] = _raise_boom
            boom = client.get("/readyz")
        invalid = raw_request(server, b"GET /AGSENTINEL_PATH HTTP/1.1 AGSENTINEL_QUERY\r\n\r\n")
    assert boom.status_code == 500 and boom.json()["code"] == "INTERNAL_ERROR"
    assert invalid.startswith(b"HTTP/1.1 400")
    _assert_nothing_leaked(server, capfd)
    routes = _access_routes(server)
    assert len(routes) == len(GATEWAY_PROBES) + 1
    assert ("GET", "/v1/actions/{action_id}", 404) in routes
    assert ("DELETE", "/v1/actions", 405) in routes
    assert ("GET", "/readyz", 500) in routes
    assert ("GET", "-", 404) in routes
    # The unexpected exception: one fixed line with its type name only.
    [error] = [r for r in server.records.records if r.levelno >= logging.ERROR]
    assert "RuntimeError" in error.getMessage() and BOOM not in server.everything()
    # Uvicorn's own warning for the invalid request line is a fixed text.
    warnings = [r.getMessage() for r in server.records.named("uvicorn.error")]
    assert warnings == ["Invalid HTTP request received."]


def test_executor_on_real_uvicorn_logs_no_request_data(capfd: pytest.CaptureFixture[str]) -> None:
    executor = _executor()
    with real_server(executor) as server, httpx.Client(base_url=server.base_url) as client:
        for probe in EXECUTOR_PROBES:
            response = _send(client, probe, f"Bearer {TOKEN}")
            assert response.status_code == probe.status, probe.name
            assert not any(m in response.text for m in MARKERS)
        executor.dependency_overrides[get_execution_store] = _raise_boom
        boom = client.post(
            "/internal/v1/executions",
            content=json.dumps({"grant_id": "00000000-0000-4000-8000-0000000000e1"}).encode(),
            headers={"Authorization": f"Bearer {TOKEN}"},
        )
    assert boom.status_code == 500 and boom.json()["code"] == "INTERNAL_ERROR"
    _assert_nothing_leaked(server, capfd)
    routes = _access_routes(server)
    assert len(routes) == len(EXECUTOR_PROBES) + 1
    assert ("POST", "/internal/v1/executions", 200) in routes
    assert ("POST", "-", 404) in routes
