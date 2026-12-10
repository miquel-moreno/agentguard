.PHONY: verify verify-integration up down

# Sandbox-safe: no network beyond PyPI, no Docker. Stops at the first failing step.
verify:
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy --strict src
	uv run mypy --strict examples/agent
	uv run pytest -m "not integration"

# ---- OWNER-RUN ONLY: these need Docker via sudo. Agents must not run them. ----
verify-integration:
	sudo docker compose --profile test run --rm tests

up:
	sudo docker compose up -d app

down:
	sudo docker compose down
