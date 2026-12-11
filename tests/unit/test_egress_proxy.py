"""TASK-031 §2 (ADR-003 D6, Amendment 1): the stdlib CONNECT-only egress proxy
`agentguard.demo.egress_proxy`, offline.

The proxy's connection handler runs behind a real listener on 127.0.0.1 (an ephemeral
port, inside the test process). The resolver and the upstream connector are injected: the
fake resolver returns fixed addresses, and the fake connector records the address it is
given and connects to a fake upstream on 127.0.0.1. Nothing leaves the machine.

Every rule of the specification has a test with its code:
- only `CONNECT api.anthropic.com:443` (host lowercased, compared exactly): case, trailing
  dot, look-alike names, IP literals (IPv4 and IPv6, on 443 too), userinfo, other ports
  → 403 `TARGET_REFUSED`; another method or a plain `GET http://…` → 405 `METHOD`;
- the request line and header block: at most 8 KiB in total, `\\r\\n\\r\\n`-terminated,
  within the header timeout, ASCII, a valid request line → otherwise 400 `BAD_REQUEST`;
- a resolution with no public address, a resolver or connect error, a connect timeout →
  502 `UPSTREAM_FAILED`, and the connector is never given a non-public address;
- more than 16 connections at once → 503 `BUSY`;
- the tunnel: `200 Connection Established`, bytes piped unchanged both ways (including
  bytes sent right after the header block); closed after the idle timeout
  (`IDLE_CLOSED`), or when both sides are done (`CLOSED`);
- the fixed response bytes (no echo of the request);
- every log record is `egress code=<CODE> status=<n>` (or the fixed internal-error line)
  and holds no request data.
"""

import asyncio
import logging
import re
import socket
from collections.abc import Awaitable, Callable, Iterator, Sequence
from typing import Any

import pytest

from agentguard.demo import egress_proxy as proxy_module
from agentguard.demo.egress_proxy import (
    ESTABLISHED,
    RESPONSES,
    Code,
    EgressProxy,
    decide,
    is_public,
)

MARKER = "marker-7c1e"
PUBLIC = "1.1.1.1"
LOGGER = "agentguard.demo.egress_proxy"
LOG_LINE = re.compile(
    r"egress code=(ALLOWED|BAD_REQUEST|METHOD|TARGET_REFUSED|UPSTREAM_FAILED|BUSY|"
    r"IDLE_CLOSED|CLOSED) status=(0|200|400|403|405|502|503)"
)
WAIT = 5.0  # a generous bound on every read in these tests


def connect_request(target: str = "api.anthropic.com:443", *headers: str) -> bytes:
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}", *headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


# --- constants and fixed bytes --------------------------------------------------------------


def test_the_constants() -> None:
    assert proxy_module.ALLOWED_HOST == "api.anthropic.com"
    assert proxy_module.ALLOWED_PORT == 443
    assert proxy_module.LISTEN_HOST == "0.0.0.0"  # noqa: S104 - the container's listener
    assert proxy_module.LISTEN_PORT == 3128
    assert proxy_module.MAX_HEADER_BYTES == 8 * 1024
    assert proxy_module.HEADER_TIMEOUT_SECONDS == 10.0
    assert proxy_module.CONNECT_TIMEOUT_SECONDS == 10.0
    assert proxy_module.IDLE_TIMEOUT_SECONDS == 120.0
    assert proxy_module.MAX_TUNNELS == 16
    assert {code.value for code in Code} == {
        "ALLOWED",
        "BAD_REQUEST",
        "METHOD",
        "TARGET_REFUSED",
        "UPSTREAM_FAILED",
        "BUSY",
        "IDLE_CLOSED",
        "CLOSED",
    }


def test_the_fixed_response_bytes() -> None:
    assert ESTABLISHED == b"HTTP/1.1 200 Connection Established\r\n\r\n"
    tail = b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    expected = {
        400: b"HTTP/1.1 400 Bad Request" + tail,
        403: b"HTTP/1.1 403 Forbidden" + tail,
        405: b"HTTP/1.1 405 Method Not Allowed" + tail,
        502: b"HTTP/1.1 502 Bad Gateway" + tail,
        503: b"HTTP/1.1 503 Service Unavailable" + tail,
    }
    assert expected == RESPONSES


# --- the decision on the header block (pure) ------------------------------------------------


@pytest.mark.parametrize(
    "head",
    [
        connect_request(),
        connect_request("API.Anthropic.COM:443"),
        b"CONNECT api.anthropic.com:443 HTTP/1.0\r\n\r\n",
        connect_request("api.anthropic.com:443", "User-Agent: x/1", "Proxy-Connection: keep"),
        connect_request("api.anthropic.com:443", "X-Empty:"),
    ],
)
def test_the_allowed_target(head: bytes) -> None:
    assert decide(head) is Code.ALLOWED


@pytest.mark.parametrize(
    "target",
    [
        "api.anthropic.com.:443",
        "api.anthropic.com.evil:443",
        "evil.api.anthropic.com:443",
        "api-anthropic.com:443",
        "api.anthropic.co:443",
        "xapi.anthropic.com:443",
        "1.1.1.1:443",
        "160.79.104.10:443",
        "127.0.0.1:443",
        "[::1]:443",
        "[2607:6bc0::10]:443",
        "::1:443",
        "api.anthropic.com:80",
        "api.anthropic.com:444",
        "api.anthropic.com:0443",
        "api.anthropic.com:443:443",
        "api.anthropic.com:",
        "api.anthropic.com",
        "user@api.anthropic.com:443",
        "user:pw@api.anthropic.com:443",
        "http://api.anthropic.com:443",
        "api.anthropic.com:443/",
        ":443",
        f"{MARKER}.example:443",
    ],
)
def test_a_refused_target(target: str) -> None:
    assert decide(connect_request(target)) is Code.TARGET_REFUSED


@pytest.mark.parametrize(
    "head",
    [
        b"GET http://api.anthropic.com/ HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n",
        b"POST http://api.anthropic.com/v1/messages HTTP/1.1\r\n\r\n",
        b"connect api.anthropic.com:443 HTTP/1.1\r\n\r\n",
        b"OPTIONS * HTTP/1.1\r\n\r\n",
        b"PUT api.anthropic.com:443 HTTP/1.1\r\n\r\n",
    ],
)
def test_another_method(head: bytes) -> None:
    assert decide(head) is Code.METHOD


@pytest.mark.parametrize(
    "head",
    [
        b"\r\n\r\n",
        b"CONNECT\r\n\r\n",
        b"CONNECT api.anthropic.com:443\r\n\r\n",
        b"CONNECT api.anthropic.com:443 HTTP/2.0\r\n\r\n",
        b"CONNECT api.anthropic.com:443 HTTP/1.1 extra\r\n\r\n",
        b"CONNECT  api.anthropic.com:443 HTTP/1.1\r\n\r\n",
        b" CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n",
        b"CONNECT api.anthropic.com:443 http/1.1\r\n\r\n",
        "CONNECT api.anthropíc.com:443 HTTP/1.1\r\n\r\n".encode(),
        b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: \xff\r\n\r\n",
        b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nno colon here\r\n\r\n",
        b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n: no name\r\n\r\n",
        b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nBad Name: x\r\n\r\n",
        b"CONNECT api.anthropic.com:443 HTTP/1.1\nHost: x\r\n\r\n",
        b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: a\rb\r\n\r\n",
        b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: a\x00b\r\n\r\n",
        b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: a\x7fb\r\n\r\n",
        b"CONNECT api.anthropic.com:443 HTTP/1.1",  # no terminator
    ],
)
def test_a_bad_request(head: bytes) -> None:
    assert decide(head) is Code.BAD_REQUEST


def test_an_oversize_head_is_a_bad_request_even_if_allowed() -> None:
    padding = "X-Pad: " + "a" * proxy_module.MAX_HEADER_BYTES
    assert decide(connect_request("api.anthropic.com:443", padding)) is Code.BAD_REQUEST


@pytest.mark.parametrize(
    ("address", "public"),
    [
        (PUBLIC, True),
        ("160.79.104.10", True),
        ("2607:6bc0::10", True),
        ("10.0.0.5", False),
        ("172.16.0.1", False),
        ("192.168.1.1", False),
        ("127.0.0.1", False),
        ("169.254.169.254", False),
        ("100.64.0.1", False),
        ("224.0.0.1", False),
        ("239.255.255.250", False),
        ("0.0.0.0", False),  # noqa: S104 - an address under test, not a listener
        ("255.255.255.255", False),
        ("::1", False),
        ("::", False),
        ("fe80::1", False),
        ("fc00::1", False),
        ("ff02::1", False),
        ("::ffff:10.0.0.1", False),
        ("::ffff:127.0.0.1", False),
        ("not-an-address", False),
        ("", False),
    ],
)
def test_is_public(address: str, public: bool) -> None:
    assert is_public(address) is public


# --- the handler behind a localhost listener ----------------------------------------------


class Upstream:
    """A fake upstream on 127.0.0.1: sends `greeting` first, then echoes what it gets."""

    def __init__(self, greeting: bytes = b"") -> None:
        self.greeting = greeting
        self.received = bytearray()
        self.closed = asyncio.Event()
        self.port = 0
        self._server: asyncio.Server | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if self.greeting:
                writer.write(self.greeting)
                await writer.drain()
            while data := await reader.read(65536):
                self.received += data
                writer.write(data)
                await writer.drain()
        except OSError:
            pass
        finally:
            self.closed.set()
            writer.close()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()


class Fakes:
    """The injected resolver and connector, recording what the proxy asks for."""

    def __init__(self, upstream: Upstream, addresses: Sequence[str] = (PUBLIC,)) -> None:
        self.upstream = upstream
        self.addresses = list(addresses)
        self.resolved: list[tuple[str, int]] = []
        self.connected: list[tuple[str, int]] = []
        self.resolver_error: BaseException | None = None
        self.connector_error: BaseException | None = None
        self.connector_hangs = False

    async def resolver(self, host: str, port: int) -> Sequence[str]:
        self.resolved.append((host, port))
        if self.resolver_error is not None:
            raise self.resolver_error
        return self.addresses

    async def connector(
        self, address: str, port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        self.connected.append((address, port))
        if self.connector_hangs:
            await asyncio.sleep(3600)
        if self.connector_error is not None:
            raise self.connector_error
        return await asyncio.open_connection("127.0.0.1", self.upstream.port)


async def listen(proxy: EgressProxy) -> tuple[asyncio.Server, int]:
    server = await asyncio.start_server(proxy.handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def read_all(reader: asyncio.StreamReader) -> bytes:
    return await asyncio.wait_for(reader.read(), WAIT)


async def one_request(port: int, data: bytes) -> bytes:
    """Send `data`, read the whole answer until the proxy closes."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(data)
    await writer.drain()
    answer = await read_all(reader)
    writer.close()
    return answer


def run(
    scenario: Callable[[EgressProxy, Fakes, int], Awaitable[Any]],
    *,
    addresses: Sequence[str] = (PUBLIC,),
    greeting: bytes = b"",
    **settings: Any,
) -> Any:
    async def main() -> Any:
        upstream = Upstream(greeting)
        await upstream.start()
        fakes = Fakes(upstream, addresses)
        proxy = EgressProxy(resolver=fakes.resolver, connector=fakes.connector, **settings)
        server, port = await listen(proxy)
        try:
            return await scenario(proxy, fakes, port)
        finally:
            for _ in range(500):  # let every handler finish (and log) before tearing down
                if proxy.active == 0:
                    break
                await asyncio.sleep(0.01)
            server.close()
            await upstream.stop()

    return asyncio.run(main())


class Records:
    """The records of the test's call phase (`caplog.records` is read when iterated)."""

    def __init__(self, caplog: pytest.LogCaptureFixture) -> None:
        self._caplog = caplog

    def __iter__(self) -> Iterator[logging.LogRecord]:
        return iter(list(self._caplog.records))


@pytest.fixture
def records(caplog: pytest.LogCaptureFixture) -> Records:
    caplog.set_level(logging.INFO, logger=LOGGER)
    return Records(caplog)


def _codes(records: Records) -> list[str]:
    return [r.getMessage() for r in records if r.name == LOGGER]


# --- refusals: fixed bytes, then closed ---------------------------------------------------


@pytest.mark.parametrize(
    ("data", "status", "code"),
    [
        (connect_request(f"{MARKER}.example:443"), 403, "TARGET_REFUSED"),
        (connect_request("api.anthropic.com.:443"), 403, "TARGET_REFUSED"),
        (connect_request("[::1]:443"), 403, "TARGET_REFUSED"),
        (connect_request("1.1.1.1:443"), 403, "TARGET_REFUSED"),
        (connect_request("api.anthropic.com:80"), 403, "TARGET_REFUSED"),
        (f"GET http://{MARKER}.example/ HTTP/1.1\r\n\r\n".encode(), 405, "METHOD"),
        (b"\x16\x03\x01\x02\x00" + MARKER.encode() + b"\r\n\r\n", 400, "BAD_REQUEST"),
    ],
)
def test_a_refused_request_gets_fixed_bytes_and_is_closed(
    records: Records, data: bytes, status: int, code: str
) -> None:
    async def scenario(_proxy: EgressProxy, fakes: Fakes, port: int) -> None:
        assert await one_request(port, data) == RESPONSES[status]
        assert fakes.resolved == [] and fakes.connected == []

    run(scenario)
    assert _codes(records) == [f"egress code={code} status={status}"]


def test_oversize_headers_without_a_terminator(records: Records) -> None:
    data = b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nX-Pad: " + b"a" * 9000

    async def scenario(_proxy: EgressProxy, fakes: Fakes, port: int) -> None:
        assert await one_request(port, data) == RESPONSES[400]
        assert fakes.resolved == []

    run(scenario)
    assert _codes(records) == ["egress code=BAD_REQUEST status=400"]


def test_the_8_kib_bound_is_on_the_whole_head(records: Records) -> None:
    base = connect_request("api.anthropic.com:443", "X-Pad: ")
    exact = connect_request(
        "api.anthropic.com:443", "X-Pad: " + "a" * (proxy_module.MAX_HEADER_BYTES - len(base))
    )
    assert len(exact) == proxy_module.MAX_HEADER_BYTES
    over = connect_request(
        "api.anthropic.com:443",
        "X-Pad: " + "a" * (proxy_module.MAX_HEADER_BYTES - len(base) + 1),
    )

    async def scenario(_proxy: EgressProxy, _fakes: Fakes, port: int) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(exact)
        await writer.drain()
        assert await asyncio.wait_for(reader.readexactly(len(ESTABLISHED)), WAIT) == ESTABLISHED
        writer.close()
        assert await one_request(port, over) == RESPONSES[400]

    run(scenario)
    assert sorted(_codes(records)) == [  # the first tunnel's close may be logged last
        "egress code=ALLOWED status=200",
        "egress code=BAD_REQUEST status=400",
        "egress code=CLOSED status=200",
    ]


def test_slow_headers_time_out(records: Records) -> None:
    async def scenario(_proxy: EgressProxy, fakes: Fakes, port: int) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n")  # never terminated
        await writer.drain()
        assert await read_all(reader) == RESPONSES[400]
        writer.close()
        assert fakes.resolved == []

    run(scenario, header_timeout=0.3)
    assert _codes(records) == ["egress code=BAD_REQUEST status=400"]


def test_a_missing_terminator_then_eof(records: Records) -> None:
    async def scenario(_proxy: EgressProxy, _fakes: Fakes, port: int) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n")
        writer.write_eof()
        assert await read_all(reader) == RESPONSES[400]
        writer.close()

    run(scenario)
    assert _codes(records) == ["egress code=BAD_REQUEST status=400"]


def test_an_empty_connection_gets_nothing(records: Records) -> None:
    """A connect and close with no byte (the container healthcheck): no answer."""

    async def scenario(_proxy: EgressProxy, _fakes: Fakes, port: int) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write_eof()
        assert await read_all(reader) == b""
        writer.close()

    run(scenario)
    assert _codes(records) == ["egress code=CLOSED status=0"]


# --- upstream failures --------------------------------------------------------------------


@pytest.mark.parametrize(
    "addresses",
    [
        ["10.0.0.5"],
        ["127.0.0.1"],
        ["169.254.169.254"],
        ["224.0.0.1"],
        ["0.0.0.0"],  # noqa: S104 - a resolved address under test
        ["::1"],
        ["fe80::1"],
        ["::ffff:10.0.0.1"],
        ["10.0.0.5", "192.168.0.7", "::1"],
        [],
    ],
)
def test_a_resolution_with_no_public_address_is_refused(
    records: Records, addresses: list[str]
) -> None:
    async def scenario(_proxy: EgressProxy, fakes: Fakes, port: int) -> None:
        assert await one_request(port, connect_request()) == RESPONSES[502]
        assert fakes.resolved == [("api.anthropic.com", 443)]
        assert fakes.connected == []

    run(scenario, addresses=addresses)
    assert _codes(records) == ["egress code=UPSTREAM_FAILED status=502"]


def test_only_public_addresses_are_connected(records: Records) -> None:
    async def scenario(_proxy: EgressProxy, fakes: Fakes, port: int) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(connect_request("API.ANTHROPIC.COM:443"))
        await writer.drain()
        assert await asyncio.wait_for(reader.readexactly(len(ESTABLISHED)), WAIT) == ESTABLISHED
        writer.close()
        # The proxy resolves its own constant, never the client's spelling.
        assert fakes.resolved == [("api.anthropic.com", 443)]
        assert fakes.connected == [(PUBLIC, 443)]

    run(scenario, addresses=["10.0.0.1", "127.0.0.1", PUBLIC, "::1"])


@pytest.mark.parametrize(
    "error",
    [socket.gaierror(socket.EAI_NONAME, "x"), OSError("x"), TimeoutError()],
    ids=["gaierror", "oserror", "timeout"],
)
def test_a_resolver_error(records: Records, error: BaseException) -> None:
    async def scenario(_proxy: EgressProxy, fakes: Fakes, port: int) -> None:
        fakes.resolver_error = error
        assert await one_request(port, connect_request()) == RESPONSES[502]
        assert fakes.connected == []

    run(scenario)
    assert _codes(records) == ["egress code=UPSTREAM_FAILED status=502"]


def test_a_connect_error(records: Records) -> None:
    async def scenario(_proxy: EgressProxy, fakes: Fakes, port: int) -> None:
        fakes.connector_error = ConnectionRefusedError()
        assert await one_request(port, connect_request()) == RESPONSES[502]
        assert fakes.connected == [(PUBLIC, 443)]

    run(scenario)
    assert _codes(records) == ["egress code=UPSTREAM_FAILED status=502"]


def test_a_connect_timeout(records: Records) -> None:
    async def scenario(_proxy: EgressProxy, fakes: Fakes, port: int) -> None:
        fakes.connector_hangs = True
        assert await one_request(port, connect_request()) == RESPONSES[502]

    run(scenario, connect_timeout=0.3)
    assert _codes(records) == ["egress code=UPSTREAM_FAILED status=502"]


# --- the tunnel ---------------------------------------------------------------------------


def test_bytes_are_piped_unchanged_both_ways(records: Records) -> None:
    greeting = bytes(range(256)) + b"\r\n\r\nfrom upstream"
    early = b"\x16\x03\x01early-bytes-after-the-head"
    payload = bytes(range(256)) * 300  # 76,800 bytes, every byte value

    async def scenario(_proxy: EgressProxy, fakes: Fakes, port: int) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(connect_request() + early)  # pipelined right after the head
        await writer.drain()
        expected = ESTABLISHED + greeting + early
        got = await asyncio.wait_for(reader.readexactly(len(expected)), WAIT)
        assert got == expected
        writer.write(payload)
        await writer.drain()
        echoed = await asyncio.wait_for(reader.readexactly(len(payload)), WAIT)
        assert echoed == payload
        assert bytes(fakes.upstream.received) == early + payload
        writer.write_eof()  # the client is done: the proxy half-closes upstream
        assert await read_all(reader) == b""
        await asyncio.wait_for(fakes.upstream.closed.wait(), WAIT)
        writer.close()

    run(scenario, greeting=greeting)
    assert _codes(records) == ["egress code=ALLOWED status=200", "egress code=CLOSED status=200"]


def test_an_idle_tunnel_is_closed(records: Records) -> None:
    async def scenario(_proxy: EgressProxy, fakes: Fakes, port: int) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(connect_request())
        await writer.drain()
        assert await asyncio.wait_for(reader.readexactly(len(ESTABLISHED)), WAIT) == ESTABLISHED
        loop = asyncio.get_running_loop()
        started = loop.time()
        assert await read_all(reader) == b""  # nothing sent either way: closed
        assert loop.time() - started >= 0.25
        await asyncio.wait_for(fakes.upstream.closed.wait(), WAIT)
        writer.close()

    run(scenario, idle_timeout=0.3)
    assert _codes(records) == [
        "egress code=ALLOWED status=200",
        "egress code=IDLE_CLOSED status=200",
    ]


def test_traffic_keeps_a_tunnel_open(records: Records) -> None:
    async def scenario(_proxy: EgressProxy, _fakes: Fakes, port: int) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(connect_request())
        await writer.drain()
        await asyncio.wait_for(reader.readexactly(len(ESTABLISHED)), WAIT)
        for _ in range(8):  # 8 x 0.1 s, well past the 0.3 s idle timeout
            await asyncio.sleep(0.1)
            writer.write(b"k")
            await writer.drain()
            assert await asyncio.wait_for(reader.readexactly(1), WAIT) == b"k"
        writer.close()

    run(scenario, idle_timeout=0.3)
    assert _codes(records)[0] == "egress code=ALLOWED status=200"
    assert "egress code=IDLE_CLOSED status=200" not in _codes(records)


def test_at_most_16_at_once(records: Records) -> None:
    async def scenario(proxy: EgressProxy, _fakes: Fakes, port: int) -> None:
        tunnels = []
        for _ in range(16):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(connect_request())
            await writer.drain()
            got = await asyncio.wait_for(reader.readexactly(len(ESTABLISHED)), WAIT)
            assert got == ESTABLISHED
            tunnels.append((reader, writer))
        assert proxy.active == 16
        assert await one_request(port, connect_request()) == RESPONSES[503]
        # One tunnel ends: a new one is accepted again.
        reader, writer = tunnels.pop()
        writer.write_eof()
        assert await read_all(reader) == b""
        writer.close()
        for _ in range(100):
            if proxy.active == 15:
                break
            await asyncio.sleep(0.01)
        assert proxy.active == 15
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(connect_request())
        await writer.drain()
        assert await asyncio.wait_for(reader.readexactly(len(ESTABLISHED)), WAIT) == ESTABLISHED
        writer.close()
        for _reader, other in tunnels:
            other.close()

    run(scenario)
    codes = _codes(records)
    assert codes.count("egress code=BUSY status=503") == 1
    assert codes.count("egress code=ALLOWED status=200") == 17


# --- logs -----------------------------------------------------------------------------------


def test_no_request_data_in_any_log_record(records: Records) -> None:
    requests = [
        connect_request(f"{MARKER}.example:443", f"X-{MARKER}: {MARKER}"),
        connect_request(f"api.anthropic.com:{MARKER}"),
        f"GET http://api.anthropic.com/{MARKER} HTTP/1.1\r\n\r\n".encode(),
        f"{MARKER} {MARKER}\r\n\r\n".encode(),
        connect_request("api.anthropic.com:443", f"Proxy-Authorization: Basic {MARKER}"),
    ]

    async def scenario(_proxy: EgressProxy, _fakes: Fakes, port: int) -> None:
        for data in requests[:-1]:
            await one_request(port, data)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(requests[-1] + MARKER.encode())
        await writer.drain()
        await asyncio.wait_for(reader.readexactly(len(ESTABLISHED) + len(MARKER)), WAIT)
        writer.write_eof()
        await read_all(reader)
        writer.close()

    run(scenario)
    ours = [r for r in records if r.name.startswith("agentguard")]
    assert ours
    for record in ours:
        message = record.getMessage()
        assert LOG_LINE.fullmatch(message), message
        assert MARKER not in message and MARKER not in str(record.args)
        assert record.exc_info is None and record.stack_info is None
    for record in records:  # asyncio's own records too
        assert MARKER not in record.getMessage()


# --- the command line -----------------------------------------------------------------------


def test_main_takes_no_arguments(capsys: pytest.CaptureFixture[str]) -> None:
    assert proxy_module.main([MARKER]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: invalid arguments\n"
