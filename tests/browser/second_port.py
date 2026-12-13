"""Another HTTP listener on the console's host name (ADR-004 Amendment 1, DR-01).

The browser container shares the console's network namespace, so `127.0.0.1:8003` here is
what any other local service on the reviewer's machine would be: the same host, another
port. It serves fixed pages only and notes, for each request, whether a cookie named
`ag_console` came with it, and whether its value is the one whose digest it was given
(`watch`). It never stores or prints a cookie's value.
"""

import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Final

from agentguard.console.cookies import SESSION_COOKIE
from agentguard.console.routes_matrix import LANGUAGES
from tests.browser.support import digest

HOST: Final = "127.0.0.1"
PORT: Final = 8003
THEMES: Final = ("light", "dark")
CONTROL_TEXT: Final = "framed control"


@dataclass(frozen=True)
class Seen:
    path: str
    host: str
    session_cookie: bool
    watched_cookie: bool  # `ag_console`, with the value whose digest is watched


def _session_digests(header: str) -> list[bytes]:
    """The digest of each `ag_console` value of a `Cookie` header."""
    pairs = (pair.partition("=") for pair in header.split(";"))
    return [digest(value.strip()) for name, _, value in pairs if name.strip() == SESSION_COOKIE]


def names_session_cookie(header: str) -> bool:
    """True if a `Cookie` header has a cookie named exactly `ag_console`."""
    return bool(_session_digests(header))


def _page(language: str, title: str, body: str) -> str:
    return (
        f'<!doctype html><html lang="{language}"><head><meta charset="utf-8">'
        f"<title>{title}</title></head><body><h1>{title}</h1>{body}</body></html>"
    )


def pages(console: str) -> dict[str, str]:
    """Every page by path. `console` is the console's origin.

    The form is complete and valid: posted from the console's own page the same fields are
    accepted, so a 403 can only come from the `Origin`."""
    found = {
        "/": _page("en", "Second port", "<p>Another listener on the console's host name.</p>"),
        "/control": _page("en", "Control", f'<p id="control-text">{CONTROL_TEXT}</p>'),
    }
    for language in LANGUAGES:
        for theme in THEMES:
            found[f"/form/{language}/{theme}"] = _page(
                language,
                "Cross-port form",
                f'<form method="post" action="{console}/{language}/theme">'
                f'<input type="hidden" name="theme" value="{theme}">'
                f'<input type="hidden" name="next" value="/{language}/sign-in">'
                '<button type="submit">send</button></form>',
            )
            found[f"/sandbox/{language}/{theme}"] = _page(
                language,
                "Sandboxed form",
                '<iframe id="sandbox" sandbox="allow-forms allow-scripts" width="600" height="300" '
                f'src="/form/{language}/{theme}"></iframe>',
            )
        found[f"/frames/{language}"] = _page(
            language,
            "Framing",
            f'<iframe id="console" width="600" height="500" src="{console}/{language}/sign-in">'
            '</iframe><iframe id="control" width="300" height="200" src="/control"></iframe>',
        )
    return found


class SecondPort:
    """The listener, in its own thread. Use as a context manager."""

    def __init__(self, console: str, port: int = PORT) -> None:
        self._pages = pages(console)
        self._lock = threading.Lock()
        self._seen: list[Seen] = []
        self._watched: bytes | None = None
        self._server = ThreadingHTTPServer((HOST, port), self._handler())
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self.port = self._server.server_address[1]
        self.origin = f"http://{HOST}:{self.port}"

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                cookies = self.headers.get_all("Cookie") or []
                digests = [found for header in cookies for found in _session_digests(header)]
                owner._note(
                    Seen(
                        self.path,
                        self.headers.get("Host", ""),
                        session_cookie=bool(digests),
                        watched_cookie=owner._watched in digests,
                    )
                )
                page = owner._pages.get(self.path)
                body = (page or "not found").encode("utf-8")
                self.send_response(404 if page is None else 200)
                kind = "text/plain" if page is None else "text/html"
                self.send_header("Content-Type", f"{kind}; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                """Nothing is logged."""

        return Handler

    def _note(self, seen: Seen) -> None:
        with self._lock:
            self._seen.append(seen)

    def watch(self, expected: bytes | None) -> None:
        """Say of each later request whether it carried the token with this digest."""
        self._watched = expected

    def clear(self) -> None:
        with self._lock:
            self._seen.clear()

    def seen(self, path: str | None = None) -> list[Seen]:
        """The requests since `clear`, optionally of one path only."""
        with self._lock:
            return [seen for seen in self._seen if path is None or seen.path == path]

    def __enter__(self) -> "SecondPort":
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
