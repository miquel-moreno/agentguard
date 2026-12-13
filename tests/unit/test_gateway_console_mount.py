"""The gateway's side of the console (TASK-039; ADR-004 §3, §5, Amendment 1 DR-10): the
token is validated if it is set, and without it no console route is mounted. There is no
route yet, so the mount is shown with a route added by the test."""

import base64
import secrets
from typing import Any

import pytest
from fastapi import APIRouter, Depends, FastAPI
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import SecretStr

from agentguard import config
from agentguard.api import console
from agentguard.config import ConfigurationError, Settings
from agentguard.main import create_app


def _settings(**changes: object) -> Settings:
    values: dict[str, object] = {"executor_token": SecretStr(secrets.token_urlsafe(32))}
    return Settings.model_validate(values | changes)


def _paths(app: FastAPI) -> set[str]:
    """Every path the app really serves, included routers as well."""
    return set(app.openapi()["paths"])


def test_the_gateway_starts_without_the_token_and_mounts_nothing() -> None:
    app = create_app(_settings())
    assert not hasattr(app.state, "console_token")
    assert not {path for path in _paths(app) if path.startswith(console.CONSOLE_PREFIX)}


def test_with_the_token_there_is_still_no_console_route() -> None:
    token = SecretStr(secrets.token_urlsafe(32))
    with_token = create_app(_settings(console_token=token))
    assert _paths(with_token) == _paths(create_app(_settings()))
    assert console.router.routes == []  # TASK-042 and TASK-043 add the first ones
    client = TestClient(with_token)
    for path in ("", "/", "/session", "/approvals"):
        headers = {"Authorization": f"Bearer {token.get_secret_value()}"}
        assert client.get(f"{console.CONSOLE_PREFIX}{path}", headers=headers).status_code == 404


@pytest.mark.parametrize("value", ["", "short", "a" * 42, "a" * 44, "a" * 42 + "."])
def test_a_malformed_token_stops_the_gateway(value: str) -> None:
    with pytest.raises(ConfigurationError) as raised:
        create_app(_settings(console_token=SecretStr(value)))
    assert str(raised.value) == config.CONSOLE_TOKEN_MESSAGE


def test_the_development_token_stops_the_gateway_in_prod() -> None:
    [known] = [v for v in config.KNOWN_DEVELOPMENT_SECRETS if "console-token" in v]
    prod = {
        "env": "prod",
        "database_url": f"postgresql+psycopg://g:{secrets.token_urlsafe(32)}@db/a",
    }
    with pytest.raises(ConfigurationError) as raised:
        create_app(_settings(console_token=SecretStr(known), **prod))
    assert str(raised.value) == config.development_secret_message("AGENTGUARD_CONSOLE_TOKEN")
    assert create_app(_settings(**prod)) is not None  # absent: nothing to refuse


# --- the dependency every future route inherits -------------------------------------------


@pytest.fixture
def token() -> str:
    return secrets.token_urlsafe(32)


@pytest.fixture
def client(token: str, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    router = APIRouter(
        prefix=console.CONSOLE_PREFIX,
        dependencies=[Depends(console.require_console_service_token)],
    )
    router.add_api_route("/probe", lambda: {"ok": True}, methods=["GET"])
    monkeypatch.setattr(console, "router", router)
    return TestClient(create_app(_settings(console_token=SecretStr(token))))


def _get(client: TestClient, *authorization: str) -> Any:
    headers = [("Authorization", value) for value in authorization]
    return client.get(f"{console.CONSOLE_PREFIX}/probe", headers=headers)


def test_the_router_itself_carries_the_check() -> None:
    assert [d.dependency for d in console.router.dependencies] == [
        console.require_console_service_token
    ]
    assert console.router.prefix == "/internal/v1/console"
    assert not [r for r in console.router.routes if isinstance(r, APIRoute)]


def test_the_token_is_needed_exactly_once(client: TestClient, token: str) -> None:
    assert _get(client, f"Bearer {token}").json() == {"ok": True}
    basic = base64.b64encode(f"x:{token}".encode()).decode()
    for headers in (
        (),
        ("",),
        (token,),
        ("Bearer",),
        (f"Bearer {token}x",),
        (f"Bearer {token[:-1]}",),
        (f"Bearer {secrets.token_urlsafe(32)}",),
        (f"Basic {basic}",),
        (f"Bearer {token}, Bearer {token}",),
        (f"Bearer {token}", f"Bearer {token}"),  # repeated
        (f"Bearer {token}", "Bearer other"),
    ):
        answer = _get(client, *headers)
        assert answer.status_code == 401, len(headers)
        assert answer.json()["code"] == "UNAUTHORIZED"
        assert answer.headers["www-authenticate"] == "Bearer"
        assert token not in answer.text
