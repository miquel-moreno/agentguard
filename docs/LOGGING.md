# Logging and error bodies

Updated: 2026-12-13 (TASK-018, external audit finding **M02**, gate C5; TASK-031, the
demo's egress proxy; TASK-039, the reviewer console).

Every service (gateway, executor and the v0.2 reviewer console) logs through one
configuration. The gateway and the executor answer every error with a fixed
`application/problem+json` body, the console with a fixed page. This page says what is logged, what
never is, and the operator rules that go with it.

## Runtime

Every service starts through the launcher, never through the `uvicorn` CLI:

```sh
python -m agentguard.serve gateway  --host 0.0.0.0 --port 8000   # compose `app`, Dockerfile CMD
python -m agentguard.serve executor --host 0.0.0.0 --port 8001   # compose `executor`
python -m agentguard.serve console  --host 0.0.0.0 --port 8002   # compose `console`
```

`agentguard.serve` builds the app, then runs Uvicorn with
`agentguard.logging_config.logging_config()` (a `dictConfig` dict in code) and
`access_log=False`, and with proxy-header handling off (no service trusts a forwarded
header). A configuration the app refuses exits with code 2 and one line on
stderr: the fixed `ConfigurationError` message, or the *names* of invalid settings,
never their values and never a traceback.

| Logger | Level | Notes |
|---|---|---|
| root | WARNING | the only handler: a plain stream to stderr |
| `agentguard` | INFO | fixed messages, `[correlation_id=<uuid>]` prefix |
| `agentguard.access` | INFO | the access line (below) |
| `uvicorn`, `uvicorn.error` | WARNING | Uvicorn's messages at this level are fixed texts |
| `uvicorn.access` | sink | NullHandler, no propagation; Uvicorn's access log is off anyway |
| `httpx`, `httpcore`, `sqlalchemy` | WARNING | they would print URLs (with query) or SQL at INFO |
| `httpx2`, `httpcore2` | WARNING | TASK-030: the demo agent's SDK installs them in dev (never in the runtime image) and Starlette's TestClient then uses `httpx2`, which logs URLs at INFO |

### The reviewer console (TASK-039)

The same configuration, access line and rules. Its own log lines are
`readiness check failed: <TypeName>` or `status <n>`, and `error page failed: <TypeName>`.
Since TASK-041 the readiness line also covers the console's database, with the type name only:
never the URL, the login or the server's message.
Since TASK-042: `session refused: <CODE>` and `session refused by the gateway` (why a session is
over, which the page never says), `console database error: <TypeName>`, and a fixed line when the
gateway does not answer as expected. The gateway writes `console session refused: <CODE>`. Who
signed in, or failed to, is in `console.security_events` and not in a log.
A refused request (wrong `Host` or `Origin`, unknown path) leaves only its access line.
Besides the list below, it never logs a password, a session or form token, a cookie or a
typed login name. The "Reference" on an error page is the request's correlation id: it is
how a person's report is matched to the log.

### The demo's egress proxy (TASK-031)

`python -m agentguard.demo.egress_proxy` (demo profile only, `docs/DEMO.md`) uses the same
`logging_config()`, on the logger `agentguard.demo.egress_proxy`. It logs fixed lines
only: `egress code=<CODE> status=<n>` (`<CODE>` one of `ALLOWED`, `BAD_REQUEST`,
`METHOD`, `TARGET_REFUSED`, `UPSTREAM_FAILED`, `BUSY`, `IDLE_CLOSED`, `CLOSED`), one per
decision and one at a tunnel's end; `egress proxy listening` / `egress proxy stopped`;
and `egress error exc_type=<TypeName>` for an unexpected exception. Never a host, port,
header or byte of a request (TLS runs end to end, so it never sees the model API key).
The agent itself (`examples/agent/`, outside the TCB) keeps Python's default logging and
sets the SDK's and the HTTP libraries' loggers to WARNING.

## The access line

Uvicorn's access log prints the raw path and query, so it is **replaced, not filtered**.
The outermost layer of each app (`agentguard.asgi.RequestGuardMiddleware`)
writes exactly one INFO record per HTTP request on `agentguard.access`:

```
<time> INFO agentguard.access [correlation_id=<uuid>] access method=<M> route=<template> status=<n> duration_ms=<n>
```

- `method`: a standard method name (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`,
  `OPTIONS`, `TRACE`, `CONNECT`), else `OTHER` (the method token is request data);
- `route`: the matched route's **template** from `scope["route"].path`, e.g.
  `/v1/actions/{action_id}`; `-` when no route matched;
- `status`: the status sent; `0` if no response could be sent (client gone);
- `duration_ms`: integer milliseconds;
- `correlation_id`: the validated inbound UUID, a generated UUID4, or the id the route
  rebound (the action request's stored correlation id), the same as the
  `X-Correlation-Id` response header.

The same values are record attributes (`http_method`, `route`, `status_code`,
`duration_ms`, `correlation_id`) for structured handlers.

## Never logged

- the raw path, query string, headers (including `Authorization` and an invalid
  `X-Correlation-Id`), client address or body;
- exception messages, `repr`s, tracebacks or stack info: failures are logged as a fixed
  text plus `type(exc).__name__` (`database error: OperationalError`); `exc_info`,
  `stack_info`, `.exception(...)`, `traceback` and logging an exception object or its
  text are rejected by an AST test over `src/agentguard` (`tests/unit/test_log_hygiene.py`);
- argument values, API keys, key secrets or hashes, tokens, passwords, read results.

## Scope: the two applications, not the database server

Everything in this document is about the gateway's and the executor's own logs (gate
C5). PostgreSQL server logs are outside the C5 scope: the server may log failing
statements and `DETAIL: Failing row contains (...)` with row values, and nothing here
redacts them. They are not exported: CI collects the logs of the application services
by name and never `db` (`docs/CI.md`, second external review R05, TASK-022). A
non-synthetic deployment needs its own PostgreSQL logging policy (which messages,
details, statements and parameters are logged; retention; redaction), tested with
synthetic markers, before real data reaches it. Do not enable verbose SQL logging.

## Errors

- An exception nothing handles is caught by the outermost layer: one ERROR line
  `unhandled exception: <TypeName>` (correlation id in the prefix) and the fixed 500
  `{"type":"about:blank","title":"Internal Server Error","status":500,"detail":"The request could not be completed.","code":"INTERNAL_ERROR"}`.
  If the response had already started it is ended without more body. The exception is
  never re-raised, so Uvicorn never logs "Exception in ASGI application" with a
  traceback. `GuardedFastAPI` makes this layer the outermost one and removes
  Starlette's `ServerErrorMiddleware` (its plain-text or debug traceback page).
- The console answers the same exception with its fixed 500 page (a plain-text line if the
  page itself fails), with the security headers and the reference.
- Framework errors are fixed problems (in the console, the fixed page of the status): unrouted path → 404 `NOT_FOUND` ("No such
  resource."), wrong method → 405 `METHOD_NOT_ALLOWED` with `Allow` kept, FastAPI's
  `RequestValidationError` → 422 `INVALID_REQUEST` without the error list (it quotes the
  input), any other framework `HTTPException` → its status with a fixed text.
- The 503 mappings are unchanged: `DATABASE_UNAVAILABLE` (both apps),
  `EXECUTION_NOT_CONFIRMED` (executor).

## Uvicorn's own messages

At WARNING and above (Uvicorn 0.56, h11), Uvicorn logs fixed texts only:
`Invalid HTTP request received.` (a malformed request line: the line itself is not
quoted; the 400 body is the same fixed text), `Unsupported upgrade request.`,
`Exceeded concurrency limit.`, `ASGI callable returned without starting/completing
response.`. The one message with a traceback, `Exception in ASGI application`, cannot
occur because the outermost layer never re-raises. No threshold above WARNING was
needed. Not covered: `asyncio.CancelledError` and other non-`Exception`
`BaseException`s propagate on purpose (cancellation); their traceback holds code
locations, not request data.

## Debug

`AGENTGUARD_DEBUG=true` is allowed only with an **explicit** `AGENTGUARD_ENV=dev` or
`AGENTGUARD_ENV=test`. With `prod`, or with `AGENTGUARD_ENV` unset (its default `dev`
does not count), the gateway and the executor refuse to start
(`refuse_debug_outside_dev_or_test`, the same pattern as the test-hooks refusal). The
compose runtime services set `AGENTGUARD_DEBUG: "false"`.

## Key-issuing CLI

`python -m agentguard.cli.keys issue …` prints the new API key **once, on stdout**, and
only the prefix on stderr. No log record at any level contains the key, its secret or
its hash (`tests/unit/test_keys_cli_logging.py`). Operator rule: **never capture the
stdout of `keys issue` into logs, CI artifacts, shell history files or chat
transcripts**; read it once into the secret store that needs it.

## Account CLI (TASK-041)

`python -m agentguard.cli.accounts create | reset` prints the temporary password **once, on
stdout**, alone on its line and only after the commit. Everything else it says is a fixed
line on stderr that repeats nothing the operator typed. `purge` prints one JSON line of
counts on stdout. No log record at any level holds the password, its hash or the login name,
and no audit event does either (`tests/unit/test_accounts_cli.py`,
`test_the_password_is_printed_once_and_is_nowhere_else`, a marker sweep). Operator rule, as
for keys: **never put that output in evidence, a log, a CI artifact or a chat.**

## Audit payloads

Audit payloads are checked by value as well as by key name:
`agentguard.domain.audit.validate_payload_values(event_type, payload)` requires every
value to have its catalogued shape (UUID ids, known reason codes, registered tool,
`int` version, known effect, aware timestamp, fixed credential and revocation
vocabularies). The owner-run integration invariants run it over every stored row.
`verify_chain` applies it to every event of the chain it verifies (gate C6, TASK-019):
a value outside its shape is a chain violation.
