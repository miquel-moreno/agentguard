"""The security headers of every response (ADR-004 §9).

Two sets: an immutable static file, and everything else (pages, errors, redirects, health).
There is no CORS header in either, and none is ever added.

`Referrer-Policy` is `same-origin` and not `no-referrer`: under `no-referrer` a browser
sends `Origin: null` with a form `POST`, and the exact `Origin` check would refuse it.
"""

from collections.abc import Mapping
from typing import Final

from starlette.datastructures import MutableHeaders

CONTENT_SECURITY_POLICY: Final = "; ".join(
    (
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self'",
        "font-src 'self'",
        "connect-src 'none'",
        "form-action 'self'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "require-trusted-types-for 'script'",
    )
)

PAGE_HEADERS: Final[Mapping[str, str]] = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
    "Cache-Control": "no-store",
}

STATIC_CACHE_CONTROL: Final = "public, max-age=31536000, immutable"
STATIC_HEADERS: Final[Mapping[str, str]] = {
    "Cache-Control": STATIC_CACHE_CONTROL,
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def is_static(headers: MutableHeaders) -> bool:
    """True for a served static file: only its handler sets the immutable cache rule."""
    return headers.get("cache-control") == STATIC_CACHE_CONTROL


def secure(headers: MutableHeaders) -> None:
    """Set (never append) the headers the response must have."""
    for name, value in (STATIC_HEADERS if is_static(headers) else PAGE_HEADERS).items():
        headers[name] = value
