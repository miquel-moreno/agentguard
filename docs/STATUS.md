# Status

Updated: 2026-12-08

## Done
- TASK-001 bootstrap — PASS. FastAPI app with `/healthz` and `/readyz`, Alembic baseline, Docker Compose (db unpublished, app on 127.0.0.1), `make verify`, unit and integration tests passing, clean-clone check passing.
- T-003 design docs — architecture, threat model, ADR-001, ADR-002, sources.

## Next
- T-002 CI on GitHub Actions (needs the GitHub repository and a corrected git author email).
- T-004 schema, database roles and seed data.

## Known follow-ups
- Replace `httpx` test client dependency per Starlette deprecation warning.
- Set `path_separator = os` in `alembic.ini` (Alembic deprecation warning).
