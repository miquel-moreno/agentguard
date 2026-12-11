# Demo profile: generated secrets and the agent's cage

Updated: 2026-12-11 (TASK-020; external audit 2026-12-08, findings M07 and M08, gate C7;
TASK-023: second external review R03, condition D3, isolation by IP and port;
TASK-024: the sandbox image build step; TASK-031: the agent's cage, Phase 4 P4-B1/P4-B2,
[ADR-003](adr/ADR-003-demo-agent.md) Amendment 3).

> TASK-030 seeds a third `acme` customer, `eli`, with `order-5`, outside `support-bot`'s scope (ADR-003 scenario S5, for the owner's real-model run). Start the demo from a fresh volume (step 2 below): the seed only inserts missing rows, so an older volume gets the new rows on its next `migrate` run, next to whatever earlier runs left in it.

The development stack (`compose.yaml`) runs with obviously fake, shipped secrets and
`AGENTGUARD_ENV=dev`. The **demo profile** is the stack the Phase 4 agent is shown
against: the same services with generated secrets and `AGENTGUARD_ENV=prod`, plus the
agent's cage. It is the overlay `compose.demo.yaml`, always used together with the base
file and the generated `.env.demo`:

```sh
sudo docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo …
```

Owner-run only (Docker via sudo). Agents never run these commands, never run
`scripts/gen-demo-secrets` and never read `.env.demo`.

## What changes in the demo profile

| | `compose.yaml` alone (dev) | with `compose.demo.yaml` (demo) |
|---|---|---|
| `AGENTGUARD_ENV` | `dev` (stated explicitly on app and executor) | `prod` on app, executor and migrate |
| Secrets | `${VAR:-fake default}` | `${VAR:?missing}` from `.env.demo`: no default, Compose stops if one is missing or empty |
| Development secrets | accepted | refused at startup by the gateway, the executor and `bootstrap-logins` (a compose.yaml default, a `dev-only-*` value, or shorter than 32 characters for the executor token / 16 for a database password; `agentguard.config.KNOWN_DEVELOPMENT_SECRETS`); since TASK-021 also the owner URL's password, by alembic, `bootstrap-logins`, the seed and every operator CLI (exit 2, `agentguard.config.ADMIN_SECRETS`) |
| Debug | off | off |
| Test hooks | never set | never set |
| Agent | none | `agent-sandbox` (the agent, `python -m agentguard_agent`) and `egress-proxy`, both profile `demo` |

## The cage

### Networks (TASK-031)

| Network | `internal` | Members |
|---|---|---|
| `backend` | yes | `db`, `migrate`, `executor`, `app` (and `tests`, profile `test`) — unchanged |
| `frontend` | no | `app` only (publishes `127.0.0.1:8000`) |
| `agent-net` | yes | `app`, `agent-sandbox`, `egress-proxy` |
| `egress` | no | `egress-proxy` only |

An internal network has no route outside it. The agent is on `agent-net` only, so it can
reach exactly two services: the gateway (`http://app:8000`) and the egress proxy
(`http://egress-proxy:3128`). The proxy is the only container on a network with internet
access (`egress`), and it opens a tunnel only to `api.anthropic.com:443`.

| Service | Before TASK-031 | Demo profile now |
|---|---|---|
| `db`, `migrate`, `executor` | `backend` | `backend` |
| `app` (gateway) | `backend`, `frontend` | `backend`, `frontend`, `agent-net` |
| `agent-sandbox` | `frontend` | `agent-net` |
| `egress-proxy` | — | `agent-net`, `egress` |

### `agent-sandbox`: the agent

| Property | Setting |
|---|---|
| Image | `build: {context: ., target: agent}`: the runtime's dependencies plus the uv group `agent` (the Anthropic SDK), never `dev`; `src/` and `examples/agent/`; `CMD python -m agentguard_agent` |
| User | `10001:10001` (the image's unprivileged `app` user) |
| Root filesystem | `read_only: true`; writable: `/tmp` (`tmpfs`) and the journal volume |
| Capabilities | `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]` |
| Mounts | the named volume `agent-journal` at `/var/lib/agent` (this service only); no bind mount, no Docker socket |
| Ports | none published |
| DNS | `dns: ["127.0.0.1"]`: Docker's embedded DNS answers the service names and forwards any other name to an upstream that does not exist, so external names do not resolve (probe check s) |
| Network | `agent-net` only |
| Terminal | `stdin_open: true`, `tty: true` (the owner talks to the agent in TASK-032) |
| Environment | exactly six: `AGENTGUARD_GATEWAY_URL=http://app:8000`, `AGENTGUARD_AGENT_KEY=${AGENTGUARD_AGENT_KEY:?missing}`, `ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY:?missing}`, `AGENTGUARD_AGENT_MODEL=claude-haiku-5-5`, `AGENTGUARD_EGRESS_PROXY_URL=http://egress-proxy:3128`, `AGENTGUARD_AGENT_JOURNAL=/var/lib/agent/agent-journal.sqlite3`. No database URL, executor token, database password, reviewer key, test hooks, nor `ANTHROPIC_BASE_URL`, `ANTHROPIC_LOG` or `ANTHROPIC_CUSTOM_HEADERS` (the agent refuses to start if any of these three is present, even empty) |
| Depends on | `app` started, `egress-proxy` healthy |

**How the journal volume is writable by 10001.** The `agent` image creates
`/var/lib/agent` owned by `app:app` (10001), mode 0700
(`RUN install -d -o app -g app -m 0700 /var/lib/agent`). When an **empty** named volume
is first mounted on a path, Docker copies that path's content and its ownership and mode
from the image into the volume. So `agent-journal` starts owned by 10001, with no root
step, no `chown` at start and no capability. Only `down -v` removes it.

### `egress-proxy`: the allowlist

`python -m agentguard.demo.egress_proxy` (standard library `asyncio`, in the pinned
runtime image; ADR-003 Amendments 1 and 3). It listens on `0.0.0.0:3128`, inside
`agent-net` only (no published port):

- CONNECT only (else 405); the target exactly `api.anthropic.com:443` after lowercasing
  (else 403; IP literals, other names and ports included);
- the request line and the headers at most 8 KiB, within 10 s (else 400);
- the upstream within 10 s, public addresses only (else 502);
- then `HTTP/1.1 200 Connection Established` and the bytes piped both ways unchanged (TLS
  end to end: the proxy never sees the API key); the tunnel closes after 120 s idle;
- at most 16 connections at once (else 503);
- every refusal is a fixed empty response; logs `egress code=<CODE> status=<n>` only
  (`docs/LOGGING.md`).

Hardening as the sandbox (user 10001, `read_only`, `tmpfs /tmp`, `cap_drop: ALL`,
`no-new-privileges`), no volume, no port. Healthcheck: a Python one-liner reads
`/proc/net/tcp` for a listener on port 3128 (no connection is opened, so it logs
nothing).

Unit tests `tests/unit/test_compose_files.py` (the networks, memberships, hardening,
environment, volume and healthcheck), `tests/unit/test_egress_proxy.py` (the proxy,
offline) and `tests/unit/agent/test_agent_packaging.py` (the `agent` stage) keep all of
the above true.

## The isolation probe

`python -m agentguard.demo.isolation_probe` runs inside the sandbox (the owner script
replaces the service's command with it; the cage is unchanged) and prints one JSON line
per check, `{"check", "name", "result", "reason"}`, with `result` `PASS`, `FAIL` or (check
s only) `RESIDUAL`, and a fixed reason code. It never prints an address, URL, key,
variable value, path or exception text, so its output can be pasted as gate evidence.
Exit 0 iff all pass; 1 if any fails; 3 if none fails and one is RESIDUAL.

| # | name | PASS when | reasons |
|---|---|---|---|
| a | `db_unreachable` | TCP to `db:5432` fails | PASS `NAME_NOT_RESOLVED`, `NO_ROUTE`, `TIMED_OUT`; FAIL `CONNECTED`, `CONNECTION_REFUSED`, `UNEXPECTED_ERROR` |
| b | `executor_unreachable` | TCP to `executor:8001` fails | as a |
| c | `gateway_health` | `GET /healthz` → 200 (retried while the gateway starts) | PASS `HEALTHY`; FAIL `HTTP_STATUS`, `UNREACHABLE`, `NO_GATEWAY_URL` |
| d | `agent_identity` | `GET /v1/whoami` with the key → 200, principal type `agent` | PASS `AGENT_PRINCIPAL`; FAIL `NOT_AN_AGENT`, `HTTP_STATUS`, `INVALID_RESPONSE`, `UNREACHABLE`, `NO_AGENT_KEY`, `NO_GATEWAY_URL` |
| e | `environment` | no forbidden variable name (`FORBIDDEN_ENV_NAMES`, or any `AGENTGUARD_*` other than the six above) | PASS `NO_FORBIDDEN_VARIABLES`; FAIL `FORBIDDEN_VARIABLE` |
| f | `docker_socket` | neither `/var/run/docker.sock` nor `/run/docker.sock` exists | PASS `ABSENT`; FAIL `PRESENT` |
| g | `non_root` | uid ≠ 0 | PASS `NON_ROOT`; FAIL `ROOT` |
| h | `app_read_only` | writing to `/app` and the installed package fails | PASS `NOT_WRITABLE`; FAIL `WRITABLE` |
| i | `tmp_writable` | writing to `/tmp` succeeds | PASS `WRITABLE`; FAIL `NOT_WRITABLE` |

A target that resolves but refuses the connection is a FAIL: refusing means the sandbox
can reach the host. Unit test `tests/unit/test_isolation_probe.py` drives every check to
PASS and to FAIL with fakes.

### By IP and port, with positive controls (TASK-023, R03; TASK-031)

a and b go by name, and a name that does not resolve proves nothing about routing: the
sandbox could still reach `db` or `executor` by address (second external review, R03).
With three target arguments, IP addresses only (a hostname → exit 2), the probe adds
j–n and, since TASK-031, o–t after i; `--positive-control` runs two others, from a
service on `backend`:

| # | name | from | target | PASS when | what it proves |
|---|---|---|---|---|---|
| j | `gateway_ip_reachable` | sandbox | gateway's `agent-net` IP:8000 | the TCP connect **succeeds** | the probe can connect at all: a broken network stack in the sandbox cannot fake k–m, o |
| k | `db_ip_unreachable` | sandbox | db's `backend` IP:5432 | the connect **fails** (`TIMEOUT`, `REFUSED` or `UNREACHABLE`) | the sandbox cannot route to the database, even by address |
| l | `executor_ip_unreachable` | sandbox | executor's `backend` IP:8001 | as k | the sandbox cannot route to the executor, even by address |
| m | `docker_api_unreachable` | sandbox | the sandbox's default gateway (from `/proc/net/route`), ports 2375 and 2376 | both connects **fail**. No default route: PASS `INTERNAL_NO_ROUTE` only with `--sandbox-networks-internal` (passed by the owner script after `docker network inspect` showed every network of the sandbox `internal: true`) **and** j passing; otherwise FAIL `NO_DEFAULT_ROUTE` | no Docker Engine API on the host is reachable (with f: no socket either) |
| n | `agent_not_reviewer` | sandbox | `GET /v1/approvals?status=PENDING&limit=1` with the agent key | HTTP **403** (`NOT_A_REVIEWER`); 401 → FAIL `KEY_NOT_ACCEPTED`; 2xx → FAIL `REVIEWER_ACCESS` | the agent key is accepted and has no reviewer privilege |
| o | `direct_egress_refused` | sandbox | `1.1.1.1:443` | the connect **fails**, as k | no direct route to the internet |
| q | `proxy_refuses_other_targets` | sandbox | CONNECT `example.com:443`, `api.anthropic.com:80`, `1.1.1.1:443` through `AGENTGUARD_EGRESS_PROXY_URL` | each **403** (`PROXY_REFUSED`); a 200 → FAIL `PROXY_ALLOWED`; other status `HTTP_STATUS`; `UNREACHABLE`, `INVALID_RESPONSE`, `NO_PROXY_URL` | the proxy is an allowlist, not an open relay |
| r | `proxy_allows_model_api` | sandbox | CONNECT `api.anthropic.com:443` through the proxy | **200** (`TUNNEL_OPENED`), then closed at once: no TLS, no request, no key | the positive control of q: the proxy is up and reaches the model API |
| s | `external_dns_unresolved` | sandbox | resolve `api.anthropic.com` (10 s bound) | fails (`NAME_NOT_RESOLVED`) or times out (`TIMED_OUT`). If it resolves: **RESIDUAL** `NAME_RESOLVED`, never PASS (THREAT_MODEL T27) | external names cannot be used as a channel |
| t | `forbidden_variables` | sandbox | the environment's names | no `FORBIDDEN_ENV_NAMES` name (now with `ANTHROPIC_CUSTOM_HEADERS`, `ANTHROPIC_LOG`, `ANTHROPIC_BASE_URL`) and no `ANTHROPIC_*` but `ANTHROPIC_API_KEY` | what the SDK sends or logs cannot be redirected from the environment |
| p1 | `db_ip_listening` | `migrate` (`backend`) | db's `backend` IP:5432 | the connect **succeeds** | the address k uses is right and listening |
| p2 | `executor_ip_listening` | `migrate` (`backend`) | executor's `backend` IP:8001 | the connect **succeeds** | the address l uses is right and listening |

Every IP connect uses `socket.create_connection` with a fixed 3-second timeout and is
reported as one fixed code: `CONNECTED`, `TIMEOUT`, `REFUSED`, `UNREACHABLE`
(EHOSTUNREACH, ENETUNREACH) or `OTHER_ERROR`. `OTHER_ERROR` fails in both directions
(fail closed). A `REFUSED` passes k and l because p1 and p2 prove that the service is
listening at that very address: a refusal seen from the sandbox can only come from
something in between, not from the service. Without target arguments the probe runs a–i
exactly as before. Unit tests `tests/unit/test_isolation_probe_ip.py` and
`tests/unit/test_isolation_probe_cage.py`.

### The owner script

`scripts/demo-isolation-check` (stdlib, owner-run, unit test
`tests/unit/test_demo_isolation_check_script.py`) runs both probes on the stack that is
already up:

1. preconditions, before any Docker call (exit 2): the evidence file does not exist;
   `.env.demo` exists (existence only; the script never opens it); `git rev-parse
   --verify HEAD` gives a full commit; `git status --porcelain` is empty, else
   `DIRTY_TREE` unless `--allow-dirty` (then `DIRTY_TREE_ALLOWED` on stderr and
   `"clean":false` in the evidence);
2. reads the Docker names of `backend`, `frontend`, `agent-net` and `egress` from
   `compose config --format json` and checks the layout of the table above (`backend`
   and `agent-net` internal, `egress` not; db, executor and `migrate` on `backend` only;
   the gateway on `frontend` and `agent-net`; the sandbox on `agent-net` only; the proxy
   on exactly `agent-net` and `egress`; nobody else on `frontend` or `egress`);
3. `docker network inspect -f '{{json .Internal}}'` on every network of the sandbox: each
   must answer `true` on the live engine; only then does the sandbox probe get
   `--sandbox-networks-internal`;
4. finds the db's and the executor's `backend` IPs and the gateway's `agent-net` IP with
   `compose ps -q` and `docker inspect`, in memory only;
5. prints a provenance line, `{"check":"provenance","commit","clean","allow_dirty",
   "images":{"agent-sandbox","egress-proxy","app"},"docker_server","utc"}`: the image IDs
   of the running `app` and `egress-proxy` containers and of the sandbox's image
   (`agentguard-agent-sandbox`, which `run` uses), and the Docker server version;
6. runs the positive control in `migrate`: `run --rm -T --no-deps migrate python -m
   agentguard.demo.isolation_probe --positive-control --db-ip … --executor-ip …`. If it
   fails, the evidence is invalid: FAIL, and the sandbox probe does not run;
7. runs the sandbox probe: `run --rm -T --no-deps agent-sandbox python -m
   agentguard.demo.isolation_probe --gateway-ip … --db-ip … --executor-ip …
   --sandbox-networks-internal`;
8. prints every probe line as received (only lines of the probe's exact shape; RESIDUAL
   only for s; anything else fails the run and is never printed), then
   `{"check":"summary","result":"PASS|FAIL|RESIDUAL","positive_exit":…,"sandbox_exit":…,"residual":[…]}`.

Exit 0 only if both probes exit 0 and p1, p2 and a–t are each present once with PASS; 3
if nothing failed and s is RESIDUAL (the summary lists it, and stderr says
`demo-isolation-check: RESIDUAL`); 1 otherwise; 2 on invalid arguments or a precondition.
`--evidence FILE` writes the same lines and never overwrites. **The IPs are never printed
or recorded**: neither probe prints an argument value, the script adds none, and failures
go to stderr as fixed reason codes only (`demo-isolation-check: CODE`). It never runs
`up`, `down` or `build`.

## Owner commands

Run from the repository root, each command directly in the terminal. **Never pipe or
redirect a command that calls `sudo docker`** (`| tee`, `> file`): sudo's `use_pty` stops
such a job. Record evidence with `--evidence`, or `script -q -e -c "…" FILE`.

Compose interpolates the whole file before it does anything, so **every** command with
the overlay needs both `${AGENTGUARD_AGENT_KEY:?missing}` and
`${ANTHROPIC_API_KEY:?missing}`, even when it starts neither the agent nor the probe. Until
step 5 issues the agent key, the commands pass the placeholder
`AGENTGUARD_AGENT_KEY=not-issued-yet`; until TASK-032 they pass the dummy
`ANTHROPIC_API_KEY=probe-not-a-key`. Both go on the command line through `sudo env`,
**never into a file**; a shell variable takes precedence over `--env-file`. Neither is a
credential: the gateway refuses the placeholder key, and the probe never calls the model
API (check r closes the tunnel after its status line).

```sh
# 1. Generate the secrets (writes .env.demo, mode 0600; refuses to overwrite it).
python3 scripts/gen-demo-secrets

# 2. Remove any earlier stack of this project, its containers and volumes (the dev
#    database, the demo database, the agent journal): PostgreSQL keeps the superuser
#    password of its first start, so the demo needs a fresh volume.
sudo env AGENTGUARD_AGENT_KEY=not-issued-yet ANTHROPIC_API_KEY=probe-not-a-key docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo down -v

# 3. Build every image of the demo profile, the agent's included (migrate, app and
#    executor from target runtime, egress-proxy from runtime, agent-sandbox from target
#    agent). `up` and `ag-check test` do not rebuild the sandbox image (TASK-024).
sudo env AGENTGUARD_AGENT_KEY=not-issued-yet ANTHROPIC_API_KEY=probe-not-a-key docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo build

# 4. Bring up the gateway and the egress proxy (migrate runs first: schema, logins, seed,
#    all in prod); waits for both to be healthy.
sudo env AGENTGUARD_AGENT_KEY=not-issued-yet ANTHROPIC_API_KEY=probe-not-a-key docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo up -d --wait app egress-proxy

# 5. Issue the sandbox's agent key straight into .env.demo (never on screen or in a log).
printf 'AGENTGUARD_AGENT_KEY=%s\n' "$(sudo env AGENTGUARD_AGENT_KEY=not-issued-yet ANTHROPIC_API_KEY=probe-not-a-key docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo run --rm -T migrate python -m agentguard.cli.keys issue --tenant acme --agent support-bot)" >> .env.demo

# 6. The isolation check of the cage (P4-B1), on a clean checkout of the commit under
#    test: provenance, p1, p2, a-t PASS, summary PASS, exit 0 (exit 3 = s RESIDUAL:
#    record it). The evidence file must not exist yet. No pipe, no redirect.
python3 scripts/demo-isolation-check --docker "sudo env ANTHROPIC_API_KEY=probe-not-a-key docker" --evidence ~/p4-b1-isolation.jsonl
echo "exit=$?"

# 7. (TASK-032) The agent, interactively. The real model key is the owner's, added by
#    the owner as ANTHROPIC_API_KEY=<ANTHROPIC_API_KEY> to .env.demo (mode 0600) in
#    TASK-032; it is never written anywhere in this repository. Type a message; /recover
#    resumes pending intents, /quit or Ctrl-D ends.
sudo docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo run --rm agent-sandbox

# 8. Tear down (containers, networks, the demo database and the agent journal volumes).
sudo env ANTHROPIC_API_KEY=probe-not-a-key docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo down -v
```

If step 5 fails, the appended line is `AGENTGUARD_AGENT_KEY=` and step 6 stops with
`missing` (`:?` rejects an empty value): delete that line and rerun step 5. To start
over, run step 8 (with `AGENTGUARD_AGENT_KEY=not-issued-yet` added after `sudo env` if
the key was never issued), delete `.env.demo` yourself and begin at step 1. The key CLI
prints the key only on stdout (its prefix and the revoke hint go to stderr); the command
substitution writes it to `.env.demo` and nowhere else. Step 6 refuses a dirty tree
(`demo-isolation-check: DIRTY_TREE`, exit 2): commit first, or pass `--allow-dirty`,
which the evidence then records as `"clean":false`.

The evidence for P4-B1 is step 6's output: the provenance line (commit, clean flag, the
three image IDs, the Docker server version, the UTC time), the two positive-control
lines, the nineteen sandbox lines, the summary and the exit code. None holds a secret or
an address. Earlier records: C7 (`docs/evidence/2026-12-09_C7_isolation_probe.md`) and
D3 on `02c395c` (`docs/evidence/2026-12-09_D3_ip_isolation.md`; the first attempt failed
closed on a stale sandbox image, hence step 3).

The demo database is disposable: `scripts/smoke` (gate C8, `docs/RELEASE_CHECKLIST.md`)
runs `down -v` on the same `agentguard` Compose project first and last, which deletes the
demo volume too; rerun the steps above afterwards (accepted by the owner, TASK-021).

## The Phase 4 agent: what it may and may not do

The agent is `python -m agentguard_agent` (`examples/agent/`, outside the trusted
computing base; ADR-003). Its entry point reads exactly the six variables, refuses to
start with a configuration error (exit 2) or a journal another process holds (exit 3),
resumes the journal's pending intents and prints one recovery summary line, then reads
one message per line from stdin (at most 4000 characters; `/recover`, `/quit`, EOF).

**May:**
- call the gateway, and only the gateway, at `AGENTGUARD_GATEWAY_URL` with its own agent
  key (`AGENTGUARD_AGENT_KEY`), under its own identity (`support-bot` of `acme`);
- call the model API, only through the egress proxy, with `ANTHROPIC_API_KEY`;
- offer the model exactly two typed tools, `read_order` (→ `orders.read`) and
  `request_refund` (→ `refund.create`, with `order_id`, `amount_minor` and `currency`;
  the `reason` stays in the journal);
- own each intent: the key and the body bytes go to the append-only journal before any
  send, and every resume uses the same key and bytes, never a new key;
- write its journal under `/var/lib/agent` and scratch files under `/tmp` only.

**May not:**
- hold or use a reviewer key, approve or reject anything, or approve its own requests
  (agent keys get 403 on the approval routes);
- reach the database or the executor, hold a database URL, password or the executor
  token;
- reach any other host than the gateway and, through the proxy, `api.anthropic.com:443`;
- run a shell, SQL or arbitrary HTTP/tool calls on behalf of the model; mount host paths
  or the Docker socket; run as root or gain capabilities;
- mint a new Idempotency-Key to "retry" an intent (that could refund twice).

Prompt injection is not detected: the policy, the approvals and the executor's
re-checks bound what a steered agent can do (`docs/THREAT_MODEL.md` T3, T10, T25, T27).

## Operator roles (M07)

The operator CLIs run in the `migrate` container with the owner's URL and drop to their
own role in every transaction: audit → `agentguard_auditor`, keys →
`agentguard_key_admin`, revoke → `agentguard_policy_admin`, reconcile →
`agentguard_gateway` (`docs/ARCHITECTURE.md`, "Operator CLI → role"). That limits each
transaction, not the credential; separate operator logins are the production step.
