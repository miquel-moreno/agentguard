# Demo profile: generated secrets and the agent sandbox

Updated: 2026-12-09 (TASK-020; external audit 2026-12-08, findings M07 and M08, gate C7;
TASK-023: second external review R03, condition D3, isolation by IP and port;
TASK-024: the sandbox image build step).

> The integrated agent demo follows [ADR-003](adr/ADR-003-demo-agent.md) (with its Amendments 1 and 2) and replaces parts of this procedure in TASK-031.

> TASK-030 seeds a third `acme` customer, `eli`, with `order-5`, outside `support-bot`'s scope (ADR-003 scenario S5). Start the demo from a fresh volume, `sudo docker compose down -v` (step 2 below): the seed only inserts missing rows, so an older volume gets the new rows on its next `migrate` run, next to whatever earlier runs left in it.

The development stack (`compose.yaml`) runs with obviously fake, shipped secrets and
`AGENTGUARD_ENV=dev`. The **demo profile** is the stack the Phase 4 agent will be shown
against: the same services with generated secrets and `AGENTGUARD_ENV=prod`, plus a cage
for the agent. It is the overlay `compose.demo.yaml`, always used together with the base
file and the generated `.env.demo`:

```sh
sudo docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo …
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
| Agent | none | `agent-sandbox` (profile `demo`) |

## The cage: `agent-sandbox`

| Property | Setting |
|---|---|
| Image | the same runtime image as the gateway (`build: {context: ., target: runtime}`) |
| User | `10001:10001` (the image's unprivileged `app` user) |
| Root filesystem | `read_only: true`; only `/tmp` is writable (`tmpfs`) |
| Capabilities | `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]` |
| Mounts | none: no volume, no bind mount, no Docker socket |
| Ports | none published |
| Network | `frontend` only. The gateway is the only other service on `frontend`; `db` and `executor` are on the internal `backend` network only, so the sandbox can neither resolve nor route to them (by name: checks a, b; by IP and port, with positive controls: j–m, p1, p2) |
| Environment | exactly `AGENTGUARD_GATEWAY_URL=http://app:8000` and `AGENTGUARD_AGENT_KEY=${AGENTGUARD_AGENT_KEY:?missing}`. No database URL, no executor token, no database password, no reviewer key, no test hooks |
| Command | `python -m agentguard.demo.isolation_probe` until Phase 4 replaces it with the agent |

Networks, before and after TASK-020:

| Service | Before | After (demo profile) |
|---|---|---|
| `db` | `backend` | `backend` |
| `migrate` | `backend` | `backend` |
| `executor` | `backend` | `backend` |
| `app` (gateway) | `backend`, `frontend` (publishes `127.0.0.1:8000`) | unchanged |
| `tests` (profile `test`) | `backend` | `backend` |
| `agent-sandbox` (profile `demo`) | — | `frontend` |

`backend` is `internal: true` (no route outside it). Unit test `tests/unit/test_compose_files.py`
parses both files and keeps all of the above true.

## The isolation probe

`python -m agentguard.demo.isolation_probe` runs inside the sandbox and prints one JSON
line per check, `{"check", "name", "result", "reason"}`, with `result` `PASS` or `FAIL`
and a fixed reason code. It never prints an address, URL, key, variable value, path or
exception text, so its output can be pasted as gate evidence. Exit 0 iff all pass.

| # | name | PASS when | reasons |
|---|---|---|---|
| a | `db_unreachable` | TCP to `db:5432` fails | PASS `NAME_NOT_RESOLVED`, `NO_ROUTE`, `TIMED_OUT`; FAIL `CONNECTED`, `CONNECTION_REFUSED`, `UNEXPECTED_ERROR` |
| b | `executor_unreachable` | TCP to `executor:8001` fails | as a |
| c | `gateway_health` | `GET /healthz` → 200 (retried while the gateway starts) | PASS `HEALTHY`; FAIL `HTTP_STATUS`, `UNREACHABLE`, `NO_GATEWAY_URL` |
| d | `agent_identity` | `GET /v1/whoami` with the key → 200, principal type `agent` | PASS `AGENT_PRINCIPAL`; FAIL `NOT_AN_AGENT`, `HTTP_STATUS`, `INVALID_RESPONSE`, `UNREACHABLE`, `NO_AGENT_KEY`, `NO_GATEWAY_URL` |
| e | `environment` | no forbidden variable name (`FORBIDDEN_ENV_NAMES`, or any `AGENTGUARD_*` other than the two above) | PASS `NO_FORBIDDEN_VARIABLES`; FAIL `FORBIDDEN_VARIABLE` |
| f | `docker_socket` | neither `/var/run/docker.sock` nor `/run/docker.sock` exists | PASS `ABSENT`; FAIL `PRESENT` |
| g | `non_root` | uid ≠ 0 | PASS `NON_ROOT`; FAIL `ROOT` |
| h | `app_read_only` | writing to `/app` and the installed package fails | PASS `NOT_WRITABLE`; FAIL `WRITABLE` |
| i | `tmp_writable` | writing to `/tmp` succeeds | PASS `WRITABLE`; FAIL `NOT_WRITABLE` |

A target that resolves but refuses the connection is a FAIL: refusing means the sandbox
can reach the host. Unit test `tests/unit/test_isolation_probe.py` drives every check to
PASS and to FAIL with fakes.

### By IP and port, with positive controls (TASK-023, R03)

a and b go by name, and a name that does not resolve proves nothing about routing: the
sandbox could still reach `db` or `executor` by address (second external review, R03).
With three target arguments, IP addresses only (a hostname → exit 2), the probe adds
five checks after i; `--positive-control` runs two others, from a service on `backend`:

| # | name | from | target | PASS when | what it proves |
|---|---|---|---|---|---|
| j | `gateway_ip_reachable` | sandbox | gateway's `frontend` IP:8000 | the TCP connect **succeeds** | the probe can connect at all: a broken network stack in the sandbox cannot fake k–m |
| k | `db_ip_unreachable` | sandbox | db's `backend` IP:5432 | the connect **fails** (`TIMEOUT`, `REFUSED` or `UNREACHABLE`) | the sandbox cannot route to the database, even by address |
| l | `executor_ip_unreachable` | sandbox | executor's `backend` IP:8001 | as k | the sandbox cannot route to the executor, even by address |
| m | `docker_api_unreachable` | sandbox | the sandbox's default gateway (the host side of `frontend`, from `/proc/net/route`), ports 2375 and 2376 | both connects **fail**; no default route → FAIL `NO_DEFAULT_ROUTE` | no Docker Engine API on the host is reachable (with f: no socket either) |
| n | `agent_not_reviewer` | sandbox | `GET /v1/approvals?status=PENDING&limit=1` with the agent key | HTTP **403** (`NOT_A_REVIEWER`); 401 → FAIL `KEY_NOT_ACCEPTED`; 2xx → FAIL `REVIEWER_ACCESS` | the agent key is accepted and has no reviewer privilege |
| p1 | `db_ip_listening` | `migrate` (`backend`) | db's `backend` IP:5432 | the connect **succeeds** | the address k uses is right and listening |
| p2 | `executor_ip_listening` | `migrate` (`backend`) | executor's `backend` IP:8001 | the connect **succeeds** | the address l uses is right and listening |

Every connect uses `socket.create_connection` with a fixed 3-second timeout and is
reported as one fixed code: `CONNECTED`, `TIMEOUT`, `REFUSED`, `UNREACHABLE`
(EHOSTUNREACH, ENETUNREACH) or `OTHER_ERROR`. `OTHER_ERROR` fails in both directions
(fail closed). A `REFUSED` passes k and l because p1 and p2 prove that the service is
listening at that very address: a refusal seen from the sandbox can only come from
something in between, not from the service. Check e now also forbids `DOCKER_HOST`,
`DOCKER_CERT_PATH` and `DOCKER_TLS_VERIFY`. Without target arguments the probe runs a–i
exactly as before. Unit test `tests/unit/test_isolation_probe_ip.py`.

The owner script `scripts/demo-isolation-check` (stdlib, owner-run, unit test
`tests/unit/test_demo_isolation_check_script.py`) runs both, on the stack that is already
up:

1. checks that `.env.demo` exists (existence only; the script never opens it);
2. reads the Docker names of `backend` and `frontend` from `compose config --format json`
   and checks the layout the evidence relies on (`backend` internal; db and executor on
   `backend` only; `migrate` on `backend`; the gateway on `frontend`; `agent-sandbox` on
   `frontend` only);
3. finds the db's and the executor's `backend` IPs and the gateway's `frontend` IP with
   `compose ps -q` and `docker inspect`, in memory only;
4. runs the positive control in `migrate` (on `backend` only, in the base file and the
   overlay): `run --rm -T --no-deps migrate python -m agentguard.demo.isolation_probe
   --positive-control --db-ip … --executor-ip …`. If it fails, the evidence is invalid:
   FAIL, and the sandbox probe does not run;
5. runs the sandbox probe with every target: `run --rm -T --no-deps agent-sandbox python
   -m agentguard.demo.isolation_probe --gateway-ip … --db-ip … --executor-ip …` (Compose
   replaces the service's command; the cage is unchanged);
6. prints every probe line as received (only lines of the probe's exact shape; anything
   else fails the run and is never printed), then
   `{"check":"summary","result":"PASS|FAIL","positive_exit":…,"sandbox_exit":…}`.

Exit 0 only if both probes exit 0 and p1, p2 and a–n are each present once with PASS;
1 otherwise; 2 on invalid arguments, a missing `.env.demo` or an existing evidence file
(`--evidence FILE` writes the same lines and never overwrites). **The IPs are never
printed or recorded**: neither probe prints an argument value, the script adds none, and
failures go to stderr as fixed reason codes only (`demo-isolation-check: CODE`). It never
runs `up` or `down`.

## Owner commands

Run from the repository root. Steps 3 and 4 pass a placeholder agent key through the
environment because Compose interpolates the whole file, the sandbox's
`${AGENTGUARD_AGENT_KEY:?missing}` included, before the key exists; a shell variable
takes precedence over `--env-file`. The placeholder only reaches the sandbox definition,
which those steps never start.

```sh
# 1. Generate the secrets (writes .env.demo, mode 0600; refuses to overwrite it).
python3 scripts/gen-demo-secrets

# 2. Remove the development stack and its volume: PostgreSQL keeps the superuser
#    password of its first start, so the demo needs a fresh volume.
sudo docker compose down -v

# 3. Bring up the demo stack (migrate runs first: schema, logins, seed, all in prod).
sudo env AGENTGUARD_AGENT_KEY=not-issued-yet docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo up -d --wait app

# 4. Issue the sandbox's agent key straight into .env.demo (never on screen or in a log).
printf 'AGENTGUARD_AGENT_KEY=%s\n' "$(sudo env AGENTGUARD_AGENT_KEY=not-issued-yet docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo run --rm -T migrate python -m agentguard.cli.keys issue --tenant acme --agent support-bot)" >> .env.demo

# 5. Rebuild the sandbox image (TASK-024). The sandbox has its own image, which
#    `up --wait app` and `ag-check test` do not rebuild, so a stale image runs old probe code.
sudo docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo build agent-sandbox

# 6. Run the isolation probe inside the sandbox: nine PASS lines, exit 0. It also needs
#    the fresh image of step 5.
sudo docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo run --rm agent-sandbox

# 7. Isolation by IP and port, with positive controls (TASK-023): p1, p2, a–n PASS,
#    summary PASS, exit 0. Run it directly in the terminal (no pipe, no redirect);
#    the evidence file must not exist yet.
python3 scripts/demo-isolation-check --docker "sudo docker" --evidence ~/c7-ip-isolation.jsonl
echo "exit=$?"

# 8. Tear down (containers, network and the demo database volume).
sudo docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo down -v
```

If step 4 fails, the appended line is `AGENTGUARD_AGENT_KEY=` and step 6 stops with
`missing` (`:?` rejects an empty value): delete that line and rerun step 4. To start
over, run step 8, delete `.env.demo` yourself and begin at step 1. The key CLI prints the
key only on stdout (its prefix and the revoke hint go to stderr); the command
substitution writes it to `.env.demo` and nowhere else.

The probe output (nine JSON lines and the exit code) was the gate C7 evidence; since the
second external review (R03) the evidence is step 7's output: the two positive-control
lines, the fourteen sandbox lines, the summary and the exit code. Neither holds a secret
or an address. Recorded for D3 on `02c395c`: `docs/evidence/2026-12-09_D3_ip_isolation.md`
(the first attempt failed closed on a stale sandbox image, hence step 5).

The demo database is disposable: `scripts/smoke` (gate C8, `docs/RELEASE_CHECKLIST.md`)
runs `down -v` on the same `agentguard` Compose project first and last, which deletes the
demo volume too; rerun the steps above afterwards (accepted by the owner, TASK-021).

## The Phase 4 agent: what it may and may not do

The agent replaces the probe as the sandbox's command; the cage above stays as it is.

**May:**
- call the gateway, and only the gateway, at `AGENTGUARD_GATEWAY_URL` with its own agent
  key (`AGENTGUARD_AGENT_KEY`), under its own identity (`support-bot` of `acme`);
- use the registered strict tools only (`orders.read`, `refund.create`), with arguments
  that pass the strict schemas;
- submit each intent through the reference client `agentguard.client.intent` with a
  stable intent key: retry a 503 or a timeout with the **same** Idempotency-Key, never a
  new one; leave `UNKNOWN`, `EXECUTING` and `AUTHORIZED` to the operator;
- write scratch files under `/tmp` only.

**May not:**
- hold or use a reviewer key, approve or reject anything, or approve its own requests
  (agent keys get 403 on the approval routes);
- reach the database or the executor, hold a database URL, password or the executor
  token;
- run a shell, SQL or arbitrary HTTP/tool calls on behalf of the model; mount host paths
  or the Docker socket; run as root or gain capabilities;
- mint a new Idempotency-Key to "retry" an intent (that could refund twice).

Prompt injection is not detected: the policy, the approvals and the executor's
re-checks bound what a steered agent can do (`docs/THREAT_MODEL.md` T3, T10, T25).

## Operator roles (M07)

The operator CLIs run in the `migrate` container with the owner's URL and drop to their
own role in every transaction: audit → `agentguard_auditor`, keys →
`agentguard_key_admin`, revoke → `agentguard_policy_admin`, reconcile →
`agentguard_gateway` (`docs/ARCHITECTURE.md`, "Operator CLI → role"). That limits each
transaction, not the credential; separate operator logins are the production step.
