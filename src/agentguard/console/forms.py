"""Reading a form `POST` (ADR-004 §9 "Input", §7 "CSRF").

The exact `Origin` was already checked by `GateMiddleware`. Here, in order:

1. one `Content-Type`, `application/x-www-form-urlencoded`, else 415;
2. at most 4 KiB, else 413 (the declared length first, then the bytes as they arrive);
3. strict decoding: ASCII, well-formed escapes, valid UTF-8, no undeclared field and none
   twice, else 400;
4. with a session, its form token (`session.csrf_token`), else 403: a missing one and a wrong
   one are the same answer;
5. every declared field, else 400.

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

MAX_FORM_BYTES: Final = 4096
CSRF_FIELD: Final = "csrf_token"
_FORM_TYPE: Final = re.compile(
    r"application/x-www-form-urlencoded(?:[ \t]*;[ \t]*charset=\"?utf-8\"?)?", re.IGNORECASE
)
_LENGTH: Final = re.compile(r"[0-9]{1,18}")
_BAD_ESCAPE: Final = re.compile(r"%(?![0-9A-Fa-f]{2})")


def parse_form(body: bytes, fields: frozenset[str]) -> dict[str, str]:
    """The fields of the body: only of `fields`, each at most once, or ValueError."""
    text = body.decode("ascii")  # UnicodeDecodeError is a ValueError
    if _BAD_ESCAPE.search(text):
        raise ValueError("malformed escape")
    form: dict[str, str] = {}
    for pair in text.split("&") if text else ():
        raw_name, separator, raw_value = pair.partition("=")
        name = unquote_plus(raw_name, errors="strict")
        if not separator or name not in fields or name in form:
            raise ValueError("unexpected field")
        form[name] = unquote_plus(raw_value, errors="strict")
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
    request: Request,
    fields: frozenset[str],
    expected_token: str | None,
    *,
    ignore_token: bool = False,
) -> dict[str, str]:
    """Exactly `fields`. `expected_token` is the form token of the request's session, checked
    here in constant time and not returned; None without a session. `ignore_token` then lets
    a form carry one: a page rendered before the session ended in another tab."""
    types = request.headers.getlist("content-type")
    if len(types) != 1 or _FORM_TYPE.fullmatch(types[0]) is None:
        raise HTTPException(415)
    may_have_token = expected_token is not None or ignore_token
    try:
        form = parse_form(
            await _read_body(request), fields | {CSRF_FIELD} if may_have_token else fields
        )
    except ValueError:
        raise HTTPException(400) from None
    presented = form.pop(CSRF_FIELD, "")
    if expected_token is not None and not hmac.compare_digest(
        presented.encode("utf-8"), expected_token.encode("utf-8")
    ):
        raise HTTPException(403)
    if form.keys() != fields:
        raise HTTPException(400)
    return form
