"""The correlation id of the HTTP request being handled, and logs that carry it.

`agentguard.api.correlation.CorrelationIdMiddleware` starts a cell for every request
(the inbound `X-Correlation-Id` if it is exactly one hyphenated UUID, else a fresh
UUID4) in a context variable. A route that learns the id of the chain it is working on
(an action request's stored correlation id) rebinds the cell with `bind_correlation`;
the middleware then sends that id in the `X-Correlation-Id` response header.

The context variable holds a mutable cell rather than the id itself: FastAPI runs sync
routes in a worker thread with a *copy* of the context, so a plain `ContextVar.set`
there would never be seen by the middleware. Every copy shares the same cell.

`get_logger` returns a logger that prefixes every message with `[correlation_id=<id>]`
(`-` outside a request) and sets `record.correlation_id`. Log messages stay fixed
codes; the id is a UUID that the code validated or generated, never raw input.
"""

import logging
import re
import uuid
from collections.abc import MutableMapping
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import Any

CORRELATION_ID_HEADER = "X-Correlation-Id"

_HEX = "[0-9a-fA-F]"
_UUID_TEXT = re.compile(f"{_HEX}{{8}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{12}}")


@dataclass(slots=True)
class CorrelationCell:
    value: uuid.UUID


_current: ContextVar[CorrelationCell | None] = ContextVar("agentguard_correlation", default=None)


def parse_header(values: list[str]) -> uuid.UUID | None:
    """The id if there is exactly one header value and it is a hyphenated UUID."""
    if len(values) != 1 or _UUID_TEXT.fullmatch(values[0]) is None:
        return None
    return uuid.UUID(values[0])


def start(value: uuid.UUID) -> tuple[CorrelationCell, Token[CorrelationCell | None]]:
    """Begin a request's correlation scope; pass the token to `reset` when it ends."""
    cell = CorrelationCell(value)
    return cell, _current.set(cell)


def reset(token: Token[CorrelationCell | None]) -> None:
    _current.reset(token)


def current_correlation() -> uuid.UUID | None:
    cell = _current.get()
    return None if cell is None else cell.value


def bind_correlation(value: uuid.UUID) -> None:
    """Make `value` the current request's correlation id (logs and response header)."""
    cell = _current.get()
    if cell is None:
        _current.set(CorrelationCell(value))
    else:
        cell.value = value


class CorrelationLogger(logging.LoggerAdapter[logging.Logger]):
    def process(
        self, msg: Any, kwargs: MutableMapping[str, Any]
    ) -> tuple[Any, MutableMapping[str, Any]]:
        value = current_correlation()
        text = "-" if value is None else str(value)
        kwargs["extra"] = {**(kwargs.get("extra") or {}), "correlation_id": text}
        return f"[correlation_id={text}] {msg}", kwargs


def get_logger(name: str) -> CorrelationLogger:
    return CorrelationLogger(logging.getLogger(name))
