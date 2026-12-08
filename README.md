# AgentGuard

FastAPI + PostgreSQL modular monolith (Python 3.12, managed with uv).

```sh
uv sync --frozen && make verify                      # lint, format, types, unit tests (no Docker)
sudo docker compose up -d app                        # owner: app on 127.0.0.1:8000 (/healthz, /readyz)
sudo docker compose --profile test run --rm tests    # owner: integration tests against Postgres
sudo docker compose down
```
