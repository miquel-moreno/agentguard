"""The queue's cursor (TASK-043; ADR-004 §5, Amendment 5).

A cursor is the position of the last item of a page, `(expires_at, approval id)`, and an
HMAC-SHA256 of it, in 75 URL-safe characters. It is opaque to the caller and it is not a
credential: the queue's query has the session's tenant and tools in it, whatever position it
starts from. The signature is there so that no position other than one this gateway gave out
is ever used.

- **Key and domain.** The key is the console's service token, which only the gateway and the
  console have; the domain below is used for nothing else.
- **Scope.** The tenant and the listed status are signed and not carried. A cursor of another
  tenant or of another list fails like a forged one: the caller answers 400.

Nothing is stored, so a cursor stays good across restarts until the token is changed.
"""

import base64
import binascii
import datetime
import hashlib
import hmac
import re
import uuid
from typing import Final

from agentguard.persistence.console_reads import QueuePosition

_DOMAIN: Final = b"ag-console-queue-cursor-v1"
_EPOCH: Final = datetime.datetime(1970, 1, 1, tzinfo=datetime.UTC)
_MICROSECOND: Final = datetime.timedelta(microseconds=1)
_TIME_BYTES: Final = 8
_POSITION_BYTES: Final = _TIME_BYTES + 16
_CURSOR: Final = re.compile(r"[A-Za-z0-9_-]{75}")  # 24 + 32 bytes


def _signature(key: bytes, tenant_id: uuid.UUID, status: str, position: bytes) -> bytes:
    # Every part but the status has a fixed length, so the parts cannot be read another way.
    message = b"\x00".join((_DOMAIN, tenant_id.bytes + position, status.encode("ascii")))
    return hmac.new(key, message, hashlib.sha256).digest()


def encode_cursor(key: bytes, tenant_id: uuid.UUID, status: str, after: QueuePosition) -> str:
    # Whole microseconds, as PostgreSQL stores them: no float, so nothing is rounded.
    microseconds = (after.expires_at - _EPOCH) // _MICROSECOND
    position = microseconds.to_bytes(_TIME_BYTES, "big", signed=True) + after.approval_id.bytes
    signed = position + _signature(key, tenant_id, status, position)
    return base64.urlsafe_b64encode(signed).rstrip(b"=").decode("ascii")


def decode_cursor(
    key: bytes, tenant_id: uuid.UUID, status: str, cursor: str
) -> QueuePosition | None:
    """The position, or None for anything that `encode_cursor` did not return for this
    tenant and status."""
    if _CURSOR.fullmatch(cursor) is None:
        return None
    try:
        signed = base64.urlsafe_b64decode(cursor + "=")
    except (binascii.Error, ValueError):
        return None
    # The last character has two spare bits: only the spelling that was given out is good.
    if base64.urlsafe_b64encode(signed).rstrip(b"=").decode("ascii") != cursor:
        return None
    position, signature = signed[:_POSITION_BYTES], signed[_POSITION_BYTES:]
    if not hmac.compare_digest(signature, _signature(key, tenant_id, status, position)):
        return None
    microseconds = int.from_bytes(position[:_TIME_BYTES], "big", signed=True)
    return QueuePosition(
        _EPOCH + microseconds * _MICROSECOND, uuid.UUID(bytes=position[_TIME_BYTES:])
    )
