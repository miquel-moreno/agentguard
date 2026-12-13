"""Reading a form `POST` (ADR-004 §9 "Input", §7 "CSRF").

The exact `Origin` was already checked by `GateMiddleware`. Here, in order:

1. one `Content-Type`, `application/x-www-form-urlencoded`, else 415;
2. at most 4 KiB, else 413 (the declared length first, then the bytes as they arrive);
3. strict decoding: ASCII, well-formed escapes, valid UTF-8, and exactly the declared
   fields, each once, else 400;
4. with a live session, its form token, else 403.

Each refusal is an HTTPException that the app answers with the fixed page: nothing of the
input is echoed or logged. The standard library parses the form, so the console needs no
multipart package.
"""

import hmac
import re
from typing import Final
from urllib.parse import unquote_plus

from starlette.exceptions import HTTPException
from starlette.requests import Request

from agentguard.console.session import SessionView

MAX_FORM_BYTES: Final = 4096
CSRF_FIELD: Final = "csrf_token"
_FORM_TYPE: Final = re.compile(
    r"application/x-www-form-urlencoded(?:[ \t]*;[ \t]*charset=\"?utf-8\"?)?", re.IGNORECASE
)
_LENGTH: Final = re.compile(r"[0-9]{1,18}")
_BAD_ESCAPE: Final = re.compile(r"%(?![0-9A-Fa-f]{2})")


def parse_form(body: bytes, fields: frozenset[str]) -> dict[str, str]:
    """Exactly `fields`, each once, or ValueError."""
    text = body.decode("ascii")  # UnicodeDecodeError is a ValueError
    if _BAD_ESCAPE.search(text):
        raise ValueError("malformed escape")
    form: dict[str, str] = {}
    for pair in text.split("&"):
        raw_name, separator, raw_value = pair.partition("=")
        name = unquote_plus(raw_name, errors="strict")
        if not separator or name not in fields or name in form:
            raise ValueError("unexpected field")
        form[name] = unquote_plus(raw_value, errors="strict")
    if form.keys() != fields:
        raise ValueError("missing field")
    return form


async def _read_body(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None:
        if _LENGTH.fullmatch(declared) is None:
            raise HTTPException(400)
        if int(declared) > MAX_FORM_BYTES:
            raise HTTPException(413)
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_FORM_BYTES:
            raise HTTPException(413)
    return bytes(body)


async def read_post_form(
    request: Request, fields: frozenset[str], session: SessionView | None
) -> dict[str, str]:
    """The form's fields. With a session the form also has `csrf_token`, checked here in
    constant time and not returned."""
    types = request.headers.getlist("content-type")
    if len(types) != 1 or _FORM_TYPE.fullmatch(types[0]) is None:
        raise HTTPException(415)
    declared = fields if session is None else fields | {CSRF_FIELD}
    try:
        form = parse_form(await _read_body(request), declared)
    except ValueError:
        raise HTTPException(400) from None
    if session is not None:
        presented = form.pop(CSRF_FIELD).encode("utf-8")
        if not hmac.compare_digest(presented, session.csrf_token.encode("utf-8")):
            raise HTTPException(403)
    return form
