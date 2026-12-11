"""The demo agent's egress proxy: CONNECT-only, to `api.anthropic.com:443` only (TASK-031;
ADR-003 D6, Amendment 1).

    python -m agentguard.demo.egress_proxy

Part of the demo cage, not of the gateway. Standard library `asyncio` only. It runs in
the `egress-proxy` service of `compose.demo.yaml`, the only member of both the internal
`agent-net` (with the agent and the gateway) and the `egress` network (internet).

Rules, in order, per connection:

1. **At most `MAX_TUNNELS` (16) connections at once**, whatever their phase (headers,
   connecting, tunnel). Beyond: 503 `BUSY`, close, nothing read.
2. **The request line and the header block**: at most `MAX_HEADER_BYTES` (8 KiB) in
   total, ending with `\\r\\n\\r\\n`, received within `HEADER_TIMEOUT_SECONDS` (10 s);
   ASCII only (no control character but the line ends; no bare CR or LF); a request line
   `<token> <target> HTTP/1.0|1.1`; every header line `<token>:<value>`. Anything else
   (oversize, timeout, missing terminator, non-ASCII, a bad line) → 400 `BAD_REQUEST`.
   A connection closed before its first byte gets no answer (`CLOSED`, status 0: the
   container healthcheck).
3. **The method must be `CONNECT`**; any other (a plain `GET http://…` included) → 405
   `METHOD`.
4. **The target must be exactly `api.anthropic.com:443`**: the authority form
   `host:port`, the host compared after lowercasing, the port the literal text `443`.
   A trailing dot, userinfo, an IPv4 or IPv6 literal (on 443 too), another name or
   another port → 403 `TARGET_REFUSED`.
5. **Upstream**: within `CONNECT_TIMEOUT_SECONDS` (10 s), resolve `ALLOWED_HOST` (the
   constant, never the client's spelling) and connect to the first **public** address
   that accepts (`is_public`: never private, loopback, link-local, multicast,
   unspecified, reserved or shared, IPv4-mapped included). No public address, a resolver
   or connect error, or the timeout → 502 `UPSTREAM_FAILED`.
6. **The tunnel**: `HTTP/1.1 200 Connection Established` (`ALLOWED`), then bytes are piped
   both ways unchanged (bytes the client sent right after the header block are forwarded
   first). The proxy never reads, logs or alters them: TLS runs end to end, so it never
   sees the API key. A side's end of stream is passed on (half-close); the tunnel ends
   when both are done (`CLOSED`), on an error (`CLOSED`), or after
   `IDLE_TIMEOUT_SECONDS` (120 s) without a byte in either direction (`IDLE_CLOSED`).

Every refusal answers fixed bytes, `HTTP/1.1 <code> <reason>\\r\\nContent-Length:
0\\r\\nConnection: close\\r\\n\\r\\n` (`RESPONSES`), with no echo of the request, and closes.

Logs (`agentguard.logging_config`): one fixed line per decision, `egress code=<CODE>
status=<n>`, `<CODE>` from `Code`; the tunnel's end is a second line (`CLOSED` or
`IDLE_CLOSED`, status 200). A request's host, port, headers and bytes are never logged.
An unexpected exception is logged as `egress error exc_type=<TypeName>` only (the loop's
handler too). No environment proxy, no redirect, no plain-HTTP forwarding, no cache, no
environment variable read.
"""

import asyncio
import contextlib
import ipaddress
import logging
import logging.config
import re
import signal
import socket
import sys
from collections.abc import Awaitable, Callable, Sequence
from enum import StrEnum
from typing import Any, Final

from agentguard.logging_config import logging_config

logger = logging.getLogger(__name__)

ALLOWED_HOST: Final = "api.anthropic.com"
ALLOWED_PORT: Final = 443
LISTEN_HOST: Final = "0.0.0.0"  # noqa: S104 - the container's listener on agent-net
LISTEN_PORT: Final = 3128
MAX_HEADER_BYTES: Final = 8 * 1024
HEADER_TIMEOUT_SECONDS: Final = 10.0
CONNECT_TIMEOUT_SECONDS: Final = 10.0
IDLE_TIMEOUT_SECONDS: Final = 120.0
MAX_TUNNELS: Final = 16
CHUNK_BYTES: Final = 64 * 1024
CLOSE_TIMEOUT_SECONDS: Final = 5.0
LINGER_SECONDS: Final = 1.0
LINGER_BYTES: Final = 64 * 1024


class Code(StrEnum):
    ALLOWED = "ALLOWED"
    BAD_REQUEST = "BAD_REQUEST"
    METHOD = "METHOD"
    TARGET_REFUSED = "TARGET_REFUSED"
    UPSTREAM_FAILED = "UPSTREAM_FAILED"
    BUSY = "BUSY"
    IDLE_CLOSED = "IDLE_CLOSED"
    CLOSED = "CLOSED"


_REASONS: Final = {
    400: "Bad Request",
    403: "Forbidden",
    405: "Method Not Allowed",
    502: "Bad Gateway",
    503: "Service Unavailable",
}
RESPONSES: Final = {
    status: (
        f"HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    for status, reason in _REASONS.items()
}
ESTABLISHED: Final = b"HTTP/1.1 200 Connection Established\r\n\r\n"
_STATUS: Final = {
    Code.BAD_REQUEST: 400,
    Code.METHOD: 405,
    Code.TARGET_REFUSED: 403,
    Code.UPSTREAM_FAILED: 502,
    Code.BUSY: 503,
}

_TERMINATOR: Final = b"\r\n\r\n"
_TCHARS: Final = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"  # an RFC 9110 token (method, field name)
_REQUEST_LINE: Final = re.compile(rf"(?P<method>{_TCHARS}) (?P<target>[!-~]+) HTTP/1\.[01]")
_HEADER_LINE: Final = re.compile(rf"{_TCHARS}:[\t -~]*")

Resolver = Callable[[str, int], Awaitable[Sequence[str]]]
Connector = Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]


def decide(head: bytes) -> Code:
    """The decision on a complete head (request line and header block, terminator
    included): ALLOWED, BAD_REQUEST, METHOD or TARGET_REFUSED. Pure."""
    if len(head) > MAX_HEADER_BYTES or not head.endswith(_TERMINATOR):
        return Code.BAD_REQUEST
    try:
        text = head[: -len(_TERMINATOR)].decode("ascii")
    except UnicodeDecodeError:
        return Code.BAD_REQUEST
    request_line, *header_lines = text.split("\r\n")
    request = _REQUEST_LINE.fullmatch(request_line)
    if request is None or not all(_HEADER_LINE.fullmatch(line) for line in header_lines):
        return Code.BAD_REQUEST
    if request.group("method") != "CONNECT":
        return Code.METHOD
    host, colon, port = request.group("target").rpartition(":")
    if colon and port == str(ALLOWED_PORT) and host.lower() == ALLOWED_HOST:
        return Code.ALLOWED
    return Code.TARGET_REFUSED


def is_public(address: str) -> bool:
    """Whether `address` is a public unicast IP address (IPv4-mapped IPv6 unwrapped)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    )


async def system_resolver(host: str, port: int) -> Sequence[str]:
    """The addresses of `host`, in the resolver's order."""
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


async def open_upstream(
    address: str, port: int
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.open_connection(address, port)


class _HeadError(Exception):
    """The head is oversize, unterminated or late (400)."""


class _EmptyError(Exception):
    """The client closed before sending a byte."""


class _UpstreamError(Exception):
    """No public address, or none accepted the connection (502)."""


async def _read_head(reader: asyncio.StreamReader) -> tuple[bytes, bytes]:
    """(the head with its terminator, the bytes read after it). Never more than
    `MAX_HEADER_BYTES` in total."""
    buffer = bytearray()
    while True:
        end = buffer.find(_TERMINATOR)
        if end >= 0:
            cut = end + len(_TERMINATOR)
            return bytes(buffer[:cut]), bytes(buffer[cut:])
        if len(buffer) >= MAX_HEADER_BYTES:
            raise _HeadError
        chunk = await reader.read(MAX_HEADER_BYTES - len(buffer))
        if not chunk:
            if not buffer:
                raise _EmptyError
            raise _HeadError
        buffer += chunk


def _log(code: Code, status: int) -> None:
    logger.info("egress code=%s status=%d", code.value, status)


async def _close(writer: asyncio.StreamWriter) -> None:
    with contextlib.suppress(Exception):
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), CLOSE_TIMEOUT_SECONDS)


async def _answer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, code: Code) -> None:
    """Log the decision, send its fixed bytes and end our side (FIN), then discard what
    the client still sends, bounded (`LINGER_BYTES` within `LINGER_SECONDS`): closing a
    socket with unread input would reset the connection and could lose the answer."""
    status = _STATUS[code]
    _log(code, status)
    with contextlib.suppress(Exception):
        writer.write(RESPONSES[status])
        await asyncio.wait_for(writer.drain(), CLOSE_TIMEOUT_SECONDS)
        if writer.can_write_eof():
            writer.write_eof()
        async with asyncio.timeout(LINGER_SECONDS):
            discarded = 0
            while discarded < LINGER_BYTES and (data := await reader.read(CHUNK_BYTES)):
                discarded += len(data)


class _Activity:
    def __init__(self, now: float) -> None:
        self.last = now


async def _pump(
    source: asyncio.StreamReader,
    sink: asyncio.StreamWriter,
    activity: _Activity,
    clock: Callable[[], float],
) -> bool:
    """Copy bytes until the source's end of stream, then half-close the sink: True. A
    connection error on either side: False (the tunnel is then torn down). The outcome is
    a value, not an exception, so the caller never touches exception objects."""
    try:
        while data := await source.read(CHUNK_BYTES):
            activity.last = clock()
            sink.write(data)
            await sink.drain()
        if sink.can_write_eof():
            sink.write_eof()
    except (OSError, RuntimeError):  # reset, broken pipe, a closed transport
        return False
    return True


class EgressProxy:
    """The connection handler (`handle`), with its collaborators and bounds injectable
    for the offline tests; the defaults are the specification's."""

    def __init__(
        self,
        *,
        resolver: Resolver = system_resolver,
        connector: Connector = open_upstream,
        max_tunnels: int = MAX_TUNNELS,
        header_timeout: float = HEADER_TIMEOUT_SECONDS,
        connect_timeout: float = CONNECT_TIMEOUT_SECONDS,
        idle_timeout: float = IDLE_TIMEOUT_SECONDS,
    ) -> None:
        self._resolver = resolver
        self._connector = connector
        self._max_tunnels = max_tunnels
        self._header_timeout = header_timeout
        self._connect_timeout = connect_timeout
        self._idle_timeout = idle_timeout
        self._active = 0

    @property
    def active(self) -> int:
        """Connections being handled now."""
        return self._active

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._active >= self._max_tunnels:
            await _answer(reader, writer, Code.BUSY)
            await _close(writer)
            return
        self._active += 1
        try:
            await self._serve(reader, writer)
        except Exception as error:  # fail closed, log the type name only
            logger.warning("egress error exc_type=%s", type(error).__name__)
        finally:
            self._active -= 1
            await _close(writer)

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            async with asyncio.timeout(self._header_timeout):
                head, early = await _read_head(reader)
        except _EmptyError:
            _log(Code.CLOSED, 0)
            return
        except (_HeadError, TimeoutError, OSError):
            await _answer(reader, writer, Code.BAD_REQUEST)
            return
        code = decide(head)
        if code is not Code.ALLOWED:
            await _answer(reader, writer, code)
            return
        try:
            async with asyncio.timeout(self._connect_timeout):
                upstream_reader, upstream_writer = await self._open_upstream()
        except (_UpstreamError, TimeoutError, OSError):
            await _answer(reader, writer, Code.UPSTREAM_FAILED)
            return
        try:
            writer.write(ESTABLISHED)
            await writer.drain()
            _log(Code.ALLOWED, 200)
            if early:
                upstream_writer.write(early)
                await upstream_writer.drain()
            idle = await self._pipe(reader, writer, upstream_reader, upstream_writer)
        finally:
            await _close(upstream_writer)
        _log(Code.IDLE_CLOSED if idle else Code.CLOSED, 200)

    async def _open_upstream(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        addresses = [a for a in await self._resolver(ALLOWED_HOST, ALLOWED_PORT) if is_public(a)]
        if not addresses:
            raise _UpstreamError
        for address in addresses:
            try:
                return await self._connector(address, ALLOWED_PORT)
            except OSError:
                continue
        raise _UpstreamError

    async def _pipe(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
    ) -> bool:
        """Pipe both ways until both ends are done, an error, or the idle timeout.
        True iff it ended idle."""
        loop = asyncio.get_running_loop()
        activity = _Activity(loop.time())
        pumps = {
            asyncio.create_task(_pump(reader, upstream_writer, activity, loop.time)),
            asyncio.create_task(_pump(upstream_reader, writer, activity, loop.time)),
        }
        idle = False
        try:
            while pumps:
                remaining = activity.last + self._idle_timeout - loop.time()
                if remaining <= 0:
                    idle = True
                    break
                done, pumps = await asyncio.wait(
                    pumps, timeout=remaining, return_when=asyncio.FIRST_COMPLETED
                )
                if not all(task.result() for task in done):
                    break  # one side failed: tear the tunnel down
        finally:
            for task in pumps:
                task.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)
        return idle


def _loop_exception(_loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
    """The loop's own error handler: the type name only, never the message or traceback."""
    error = context.get("exception")
    name = type(error).__name__ if isinstance(error, BaseException) else "None"
    logger.warning("egress error exc_type=%s", name)


async def serve(
    host: str = LISTEN_HOST, port: int = LISTEN_PORT, proxy: EgressProxy | None = None
) -> None:
    """Listen until SIGTERM or SIGINT."""
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(_loop_exception)
    stop = asyncio.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stop.set)
    handler = EgressProxy() if proxy is None else proxy
    server = await asyncio.start_server(handler.handle, host, port)
    logger.info("egress proxy listening")
    async with server:
        await stop.wait()
    logger.info("egress proxy stopped")


def main(argv: Sequence[str] | None = None) -> int:
    """0 after a clean stop; 2 on any argument (it takes none)."""
    arguments = sys.argv[1:] if argv is None else list(argv)
    if arguments:
        print("error: invalid arguments", file=sys.stderr)
        return 2
    logging.config.dictConfig(logging_config())
    asyncio.run(serve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
