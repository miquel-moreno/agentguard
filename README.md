# AgentGuard

FastAPI + PostgreSQL modular monolith (Python 3.12, managed with uv).

```sh
uv sync --frozen && make verify                      # lint, format, types, unit tests (no Docker)
sudo docker compose up -d app                        # owner: app on 127.0.0.1:8000 (/healthz, /readyz)
sudo docker compose --profile test run --rm tests    # owner: integration tests against Postgres
sudo docker compose down
```

What AgentGuard guarantees, and what it does not: [`docs/GUARANTEES.md`](docs/GUARANTEES.md).
Design: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

Both services start with `python -m agentguard.serve gateway|executor` (one log
configuration, Uvicorn's access log replaced by our own; see `docs/LOGGING.md`).

Operator rule: `python -m agentguard.cli.keys issue …` prints the new API key once, on
stdout. **Never capture that stdout into logs, CI artifacts or transcripts**; read it
once into the secret store that needs it (the key is never written to any log record).

Every operator CLI drops to its own database role first (audit → `agentguard_auditor`,
keys → `agentguard_key_admin`, revoke → `agentguard_policy_admin`, reconcile →
`agentguard_gateway`; `docs/ARCHITECTURE.md`).

## Demo profile (generated secrets, isolated agent sandbox)

`compose.yaml`'s secrets are development values; with `AGENTGUARD_ENV=prod` the services
refuse them. The demo profile is the overlay `compose.demo.yaml` with generated secrets
and the `agent-sandbox` service; details and the isolation probe in
[`docs/DEMO.md`](docs/DEMO.md). Owner commands, from the repository root:

```sh
python3 scripts/gen-demo-secrets                     # 1. writes .env.demo (0600, never overwritten)
sudo docker compose down -v                          # 2. drop the dev stack and its volume
sudo env AGENTGUARD_AGENT_KEY=not-issued-yet docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo up -d --wait app
printf 'AGENTGUARD_AGENT_KEY=%s\n' "$(sudo env AGENTGUARD_AGENT_KEY=not-issued-yet docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo run --rm -T migrate python -m agentguard.cli.keys issue --tenant acme --agent support-bot)" >> .env.demo
sudo docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo run --rm agent-sandbox   # probe: 9 PASS, exit 0
sudo docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo down -v                 # tear down
```
