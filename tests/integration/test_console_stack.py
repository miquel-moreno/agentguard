"""The running console, called from the test runner over the Compose network `console-gw`
(TASK-039; ADR-004 §3, Amendment 1 DR-10). Owner-run.

These are the only integration tests that use the running `console` and `app` services
(compose.yaml: `tests` waits for the console to be healthy). They send the `Host` a browser
on the owner's machine sends. The published port is not tested from here: a container's
own 127.0.0.1 says nothing about the host's (TASK-040 and TASK-049 do that).
"""

from collections.abc import Iterator

import httpx
import pytest
from sqlalchemy import text

from agentguard.config import Settings
from agentguard.db import build_admin_engine

pytestmark = pytest.mark.integration

CONSOLE = "http://console:8002"
HOST = "127.0.0.1:8002"  # compose.yaml: AGENTGUARD_CONSOLE_ORIGIN
ORIGIN = f"http://{HOST}"
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "font-src 'self'; connect-src 'none'; form-action 'self'; base-uri 'none'; "
    "frame-ancestors 'none'; require-trusted-types-for 'script'"
)


@pytest.fixture
def browser() -> Iterator[httpx.Client]:
    with httpx.Client(
        base_url=CONSOLE, headers={"Host": HOST}, trust_env=False, timeout=10.0
    ) as client:
        yield client


def test_healthz(browser: httpx.Client) -> None:
    answer = browser.get("/healthz")
    assert (answer.status_code, answer.json()) == (200, {"status": "ok"})


def test_readyz_is_true_with_the_gateway_and_the_database_up(browser: httpx.Client) -> None:
    answer = browser.get("/readyz")
    assert (answer.status_code, answer.json()) == (200, {"status": "ready"})
    # The check really used the console's own login (its pool keeps the connection open).
    engine = build_admin_engine(Settings())
    try:
        with engine.connect() as connection:
            logins = connection.execute(
                text("SELECT count(*) FROM pg_stat_activity WHERE usename = 'console_app'")
            ).scalar_one()
    finally:
        engine.dispose()
    assert logins >= 1


@pytest.mark.parametrize(
    ("language", "title"), [("es", "Consola de revisión"), ("en", "Review console")]
)
def test_the_sign_in_page(browser: httpx.Client, language: str, title: str) -> None:
    answer = browser.get(f"/{language}/sign-in")
    assert answer.status_code == 200
    assert f"<h1>{title}</h1>" in answer.text
    assert answer.headers["content-security-policy"] == CSP
    assert answer.headers["cache-control"] == "no-store"
    assert "set-cookie" not in answer.headers


def test_the_theme_form_needs_the_exact_origin(browser: httpx.Client) -> None:
    form = {"theme": "dark", "next": "/en/sign-in"}
    accepted = browser.post("/es/theme", data=form, headers={"Origin": ORIGIN})
    assert (accepted.status_code, accepted.headers["location"]) == (303, "/en/sign-in")
    assert accepted.headers["set-cookie"].startswith("ag_theme=dark; ")
    for origin in (CONSOLE, "http://127.0.0.1:8000", "null"):
        refused = browser.post("/es/theme", data=form, headers={"Origin": origin})
        assert refused.status_code == 403, origin
        assert "set-cookie" not in refused.headers


def test_the_containers_own_name_is_not_an_accepted_host(browser: httpx.Client) -> None:
    assert browser.get("/es/sign-in", headers={"Host": "console:8002"}).status_code == 400
