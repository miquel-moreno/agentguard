# Demo profile: generated secrets and the agent sandbox

Updated: 2026-12-09 (TASK-020; external audit 2026-12-08, findings M07 and M08, gate C7).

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
| Network | `frontend` only. The gateway is the only other service on `frontend`; `db` and `executor` are on the internal `backend` network only, so the sandbox can neither resolve nor route to them |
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

# 5. Run the isolation probe inside the sandbox: nine PASS lines, exit 0.
sudo docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo run --rm agent-sandbox

# 6. Tear down (containers, network and the demo database volume).
sudo docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo down -v
```

If step 4 fails, the appended line is `AGENTGUARD_AGENT_KEY=` and step 5 stops with
`missing` (`:?` rejects an empty value): delete that line and rerun step 4. To start
over, run step 6, delete `.env.demo` yourself and begin at step 1. The key CLI prints the
key only on stdout (its prefix and the revoke hint go to stderr); the command
substitution writes it to `.env.demo` and nowhere else.

The probe output (nine JSON lines and the exit code) is the gate C7 evidence; it holds
no secret.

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
