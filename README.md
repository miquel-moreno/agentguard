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
