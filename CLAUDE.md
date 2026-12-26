# AgentGuard — agent notes

## Purpose
FastAPI + PostgreSQL modular monolith. Code in `src/agentguard/`, Alembic migrations in
`migrations/`, tests in `tests/unit` (no DB) and `tests/integration` (`@pytest.mark.integration`).

## Verified commands (sandbox-safe)
- `uv sync --frozen` — install exactly what `uv.lock` pins.
- `make verify` — ruff check, ruff format --check, mypy --strict src, mypy --strict examples/agent,
  pytest -m "not integration".

## Owner-run only (Docker via sudo; agents never run these)
- `make verify-integration`, `make up`, `make down` (all `sudo docker compose …`).
- Operator CLIs run in the one-shot `migrate` container (admin URL):
  `sudo docker compose run --rm migrate python -m agentguard.seed`,
  `sudo docker compose run --rm migrate python -m agentguard.cli.keys issue --tenant acme --agent support-bot`,
  reviewer key: `sudo docker compose run --rm migrate python -m agentguard.cli.keys issue --tenant acme --reviewer reviewer-alice`,
  `sudo docker compose run --rm migrate python -m agentguard.cli.db bootstrap-logins`,
  audit trace (read-only; exit 0 ok, 3 violations, 2 unknown):
  `sudo docker compose run --rm migrate python -m agentguard.cli.audit trace --tenant acme --request <uuid>`
  (or `--correlation <uuid>`),
  reconciler (one pass, never creates an effect; exit 0 ok, 3 anomalies, 2 invalid/unknown tenant):
  `sudo docker compose run --rm migrate python -m agentguard.cli.reconcile run [--tenant acme] [--limit N] [--grace-seconds S] [--dry-run]`,
  revocation (as `agentguard_policy_admin`; exit 0 done, 4 nothing to revoke, 2 unknown target/invalid,
  1 database error or lock timeout; reason codes OPERATOR_REQUEST | SECURITY_INCIDENT | POLICY_ERROR | CUSTOMER_REQUEST):
  `sudo docker compose run --rm migrate python -m agentguard.cli.revoke policy --tenant acme --version <uuid> --reason-code SECURITY_INCIDENT --operator alice [--dry-run]`,
  `sudo docker compose run --rm migrate python -m agentguard.cli.revoke action --tenant acme --request <uuid> --reason-code CUSTOMER_REQUEST --operator alice [--dry-run]`.
- Gate C8 evidence (owner, in order, `docs/RELEASE_CHECKLIST.md`): `bash scripts/regression-proof`
  (temporary worktree of `82b59b1`: the regression file fails there, passes on HEAD; exit 0 iff so;
  `[--old <commit>] [--file <path>]`, e.g. `--old 071c378 --file tests/regressions/test_review2_reproductions.py`;
  refuses untracked files),
  `bash scripts/regression-proof-db --docker "sudo docker" [--old 071c378] [--file tests/regressions_db/…]`
  (TASK-022: worktrees of the old commit and HEAD, Compose projects `agentguard-proof-old|head`, each
  test FAILED@old and PASSED@HEAD; exit 0 iff so, 1 otherwise, 2 preconditions),
  `python3 scripts/smoke --docker "sudo docker" [--evidence FILE]` (deletes the `agentguard`
  volumes: `down -v` first and last), gitleaks on the host in `git` mode with `.gitleaks.toml`,
  `.mailmap`, push from Windows PowerShell (no tokens in WSL), green CI (the repo is public
  since 2026-12-12; `main` is protected: push to `ci-check` first, then `main`).
- Second-review proofs (owner, `docs/RELEASE_CHECKLIST.md` §9): `regression-proof-db`,
  `regression-proof --old 071c378 --file tests/regressions/test_review2_reproductions.py`,
  `regression-proof`, `demo-isolation-check`. sudo note: sudo's `use_pty` stops a job whose
  output is redirected; never `> file`/`| tee` a command that calls `sudo docker` (smoke,
  regression-proof-db, demo-isolation-check): run it directly, or `script -q -e -c "…" FILE`.
  Evidence: `docs/evidence/2026-12-09_D1_D2_regression_proofs.md` (D1, D2 PASS on `32091e6`).
- Second-review conditions D1–D4 are PASS; `docs/evidence/` holds the records (D4: `2026-12-10_D4_final_evidence.md`).
- Closing review 2026-12-10 (`docs/audits/2026-12-10_phase3r_closing_review_result.md`): APTO CON
  RESERVAS; Phase 3R closed. **Phase 4 authorized by the PO on 2026-12-10, on `b3aa879`**, with the
  acceptance criteria P4-A1…P4-D8 in `docs/ROADMAP.md` ("Phase 4 acceptance criteria (from the
  closing review)"). Never edit or reformat `docs/audits/` (owner copies, byte-exact).
  F01 proof (owner): `bash scripts/regression-proof --old b3aa879 --file tests/regressions/test_closing_review_reproductions.py`.
- Phase 4 design: `docs/adr/ADR-003-demo-agent.md` (TASK-028). The agent is an example in
  `examples/agent/`, outside the TCB. It has exactly two typed tools (`read_order`,
  `request_refund`; `reason` is never sent). The orchestrator owns intents: an append-only
  SQLite journal is written before any send, and recovery uses the same key and body
  bytes. The model is `claude-haiku-5-5` (`AGENTGUARD_AGENT_MODEL`). Tests and CI only ever
  use the scripted fake model: no Anthropic key or network in CI, and never a realistic
  key in the repo (placeholder `<ANTHROPIC_API_KEY>`). Egress: `agent-net` with a pinned
  Squid (superseded by ADR-003 Amendment 1: a stdlib CONNECT-only proxy) allowing CONNECT
  `api.anthropic.com:443` only. Scenarios S1–S10. Plan:
  TASK-029 to TASK-032 (`docs/ROADMAP.md`, "Phase 4 plan (ADR-003)").
- Agent orchestrator (TASK-029, P4-A2; ADR-003 Amendment 1): package `agentguard_agent` in
  `examples/agent/` (pytest `pythonpath`; `make verify` also runs
  `mypy --strict examples/agent`; the Dockerfile test stage copies `examples/`). Journal
  `journal.py` (append-only SQLite: triggers, UNIQUE key, exclusive lock at open,
  `user_version` 1); `orchestrator.py` sends only the stored key and body bytes through
  `IntentClient.submit_bytes` (`submit` delegates to it via `serialize_body`), never a new
  key on `recover()`, journal-wide duplicate guard, bounds 1 call/turn, 8 turns/message,
  20 resumes/run; `fake_model.ScriptedModel` only. Client: `Recorded`/`OperatorNeeded`
  `reason_code` (validated `^[A-Z][A-Z0-9_]{0,63}$`, read after classification,
  `compare=False`); `agentguard.client.read.OrderReader` (new key per read, strict
  `OrderView` or `ReadUnavailable`). Tests `tests/unit/agent/`, integration
  `tests/integration/test_agent_orchestrator.py` (I1–I4).
- Real model adapter (TASK-030, P4-A3; ADR-003 Amendment 2): `anthropic==2.20.0` in the uv
  group `agent`, included by `dev` (runtime stage `--no-dev` never installs it;
  `test_agent_packaging.py`); its HTTP library is `httpx2` (Starlette's TestClient then uses
  it too: `logging_config` and `tests/support.CLIENT_SIDE_LOGGERS` quiet `httpx2`/`httpcore2`).
  `anthropic_model.py` is the only importer of `anthropic`/`httpx2` (AST guard
  `test_agent_ast_guard.py`); offline tests only (`httpx2.MockTransport`, credential literal
  `offline-test-not-a-key`). `ToolCall(call_id, …)`/`ToolResult(call_id, …)`; stop `other`;
  `ModelUnavailableError` → `the assistant is unavailable right now`. `config.py`
  (`AgentConfig.from_env`, `build_orchestrator`; no `__main__`; `SANDBOX_ENV_NAMES` unchanged
  until TASK-031). Seed: acme customer `eli` + `order-5` outside `support-bot`'s scope.
  Scenarios S1–S10: data `scenarios.py`, integration `tests/integration/test_agent_scenarios.py`.
- Agent cage (TASK-031, P4-B1/P4-B2; ADR-003 Amendment 3; `docs/DEMO.md`): proxy
  `agentguard.demo.egress_proxy` (stdlib, CONNECT `api.anthropic.com:443` only, offline tests
  `test_egress_proxy.py`; never `.exception(` there: the log AST guard forbids it). Demo networks:
  `agent-net` internal (app, agent-sandbox, egress-proxy), `egress` (proxy only), `frontend` app
  only. `agent-sandbox` = the agent (Dockerfile target `agent`, `--no-dev --group agent`; volume
  `agent-journal` at `/var/lib/agent`; exactly six env vars = `SANDBOX_ENV_NAMES`);
  `python -m agentguard_agent` (`__main__.py`, the only `os.environ` reader; exits 2/3/1/130).
  `ANTHROPIC_CUSTOM_HEADERS|_LOG|_BASE_URL` present → `ConfigError` and in `FORBIDDEN_ENV_NAMES`.
  `recover()` never appends an unchanged outcome. Probe adds o, q, r, s (RESIDUAL, exit 3), t;
  m passes without a route only with `--sandbox-networks-internal` + j. The owner script adds
  a provenance line and refuses a dirty tree (exit 2) unless `--allow-dirty`; the overlay needs
  `ANTHROPIC_API_KEY` for every command: dummy `probe-not-a-key` via `sudo env …`, never in a file.
  S4/S5 use fresh tenants (`make_tenant`).
- Real-model run (TASK-032, P4-B3; ADR-003 Amendment 4; `docs/DEMO.md` "Real-model run"):
  owner-only `uv run python scripts/demo-agent-run --docker "sudo docker" --transcripts DIR
  [--evidence FILE] [--scenario-timeout S] [--allow-dirty] [--yes]` (S1–S7, S10; S8/S9
  integration-only; exit 0 PASS, 1 oracle FAIL, 2 precondition, 4 TIMEOUT/ERROR; refuses
  `ANTHROPIC_API_KEY` in its env or `--docker`; reads `.env.demo` names only; transcripts
  0600, never printed; agents never run it). Oracle: `python -m agentguard.demo.oracle
  [--since …]` in `migrate` (`agentguard_gateway`, READ ONLY; checks names/counts only),
  wrapped by `python3 scripts/demo-oracle --docker "sudo docker"`. O1–O8 live in
  `agentguard.sql_oracle` (`tests/integration/invariants.py` imports them; independence
  test `test_oracle_independence.py`). P4-B1 evidence `docs/evidence/2026-12-11_P4-B1_*`
  (the JSONL byte-exact; never edit). Release: `LICENSE` Apache-2.0 (canonical sha256
  tested), `NOTICE`, `SECURITY.md`, `CHANGELOG.md`, `docs/RELEASE.md` (branch protection,
  v0.1.0 checklist, SHA-pin lookups: pinning is TASK-033); README links tested
  (`test_readme_links.py`, `test_release_files.py`).
- Phase 4 closed (TASK-033, ADR-003 Amendment 5): real-model run evidence
  `docs/evidence/2026-12-12_P4-B3_real_model_run.{jsonl,md}` (`1449cf4`, all PASS; the
  JSONL byte-exact, never edit; `test_p4_b3_evidence.py`). Every `uses:` in
  `.github/workflows/` is `owner/repo@<40 hex>  # vX.Y.Z`; `test_ci_workflow.py`
  `EXPECTED_PINS` holds the exact SHAs (a pin change updates it in the same PR).
  `pyproject.toml` `license = "Apache-2.0"`, `license-files`. CHANGELOG `0.1.0
  (2026-12-12)`. P4-C1/P4-C2 are owner steps only (`docs/RELEASE.md` §3: commit,
  gitleaks, push, CI → tag → release → noreply check → public → branch protection →
  superseded Dependabot PRs).
- After v0.1.0 (TASK-034): `README.es.md` is the Spanish translation of `README.md` and
  must be kept in step with it in the same task: `tests/unit/test_readme_es.py` enforces
  the `##` sections (an explicit English → Spanish heading map, same order), every fenced
  code block byte-identical, the same link targets and the language switch; the other docs
  stay English only. `scripts/demo-showcase` (owner-run, dev stack, never `.env.demo`;
  agents never run it) records the demo GIF per `docs/SHOWCASE.md`.
- v0.1.1 (TASK-035; post-release review `docs/audits/2026-12-12_v0.1.0_post_release_review_result.md`,
  OK WITH CORRECTIONS; ADR-003 Amendment 6). **Sticky uncertainty:** once a send of an
  intent had an unknown outcome, a later `Rejected`/`Conflict` never makes it final. The
  client returns `NotConfirmed` `PRIOR_ATTEMPT_UNCERTAIN` (`answer_code`, `compare=False`;
  `rejection_code`) when a 409/4xx follows an ambiguous attempt in one call; the
  orchestrator appends `NEEDS_RECONCILIATION` (non-final; `cause` = the code) for any
  resume or `journal.ever_uncertain` intent; recovery resends stored key and bytes only.
  A fresh first-attempt rejection stays final. **Journal binding:** schema
  `user_version` 2, append-only one-row `journal_binding` (gateway URL, lowercase, no
  trailing `/`); `Journal(path, *, gateway_url, clock)`; another URL →
  `JournalBindingError` (`journal is bound to a different gateway`, entry point exit 2);
  a version-1 journal is migrated on open (rows byte-identical). The agent key is not
  bound (follow-up: agent identity). Regressions `tests/regressions/test_post_release_reproductions.py`
  (owner proof `bash scripts/regression-proof --old 6bd32f6 --file tests/regressions/test_post_release_reproductions.py`);
  integration I5. Branch protection (P4-C2) done 2026-12-12: rulesets `main` (four
  required checks) and `release-tags`; the owner's push is two steps:
  `git push origin HEAD:refs/heads/ci-check`, CI green, then `git push origin main`.
  Public name Actarven at the v0.2 publication (brand only). The evidence clarification
  `docs/evidence/2026-12-12_P4-B3_clarification.md`. v0.1.1 = `c4d301a` (TASK-036).

## v0.2 rules (TASK-037 on; `docs/adr/ADR-004-reviewer-console.md`, Accepted with Amendments 1 to 5)
**Console skeleton (TASK-039)**, `src/agentguard/console/`: `python -m agentguard.serve console
--host 0.0.0.0 --port 8002` (compose service `console`, image target `console`, uv group
`console`; `http://127.0.0.1:8002/` after `sudo docker compose up -d`, owner). A route exists only if
`routes_matrix.ROUTE_MATRIX` has its row as `implemented` **and** it is mounted in `app.py` (a
test compares both, and the ADR's table). The gateway's console routes go on the `router` of
`agentguard/api/console.py`. The shared outermost layer is `agentguard.asgi`. Visible text only
in `catalogue.py` and `catalogue_review.py`; `static/css/tokens.css` is a byte copy of the approved file, changes go in
`console.css`; never edit the fonts or the brand files. Settings `AGENTGUARD_CONSOLE_TOKEN`
(43 characters, `secrets.token_urlsafe(32)`; optional in the gateway), `_ORIGIN`, `_TIMEZONE`,
`_GATEWAY_URL`. Tests `tests/unit/console/`, integration `tests/integration/test_console_stack.py`.
History has the state filter and cursor only (Amendment 2).

**Reviewer accounts (TASK-041)**, `docs/ARCHITECTURE.md` and `docs/DEMO.md` ("Reviewer accounts"):
migration `0015_console` (schema `console`). Accounts are made only by the owner, never by the
seed: `sudo docker compose --profile tools run --rm console-admin python -m agentguard.cli.accounts
create|disable|reset|purge …`. **Agents never run the account CLI** (it prints a password), and that
password never goes into evidence, a report or a chat. The login `console_app` has nothing in
`public`; only `console/store.py` may import `agentguard.db`, and only the names in `STORE_NAMES`
(`test_console_packaging.py`). Passwords: `console/passwords.py` (our Argon2id constants; make one
`new_password_gate()` per process; `BUSY` → 503); never call it a NIST-compliant list. The purge never deletes a row with 100 or more failures,
so a `source` counter must stay below 100. Events `console_account.*`: actor `operator-cli`,
payload exactly `{account_id, reviewer_id}`. Settings `AGENTGUARD_CONSOLE_DB_PASSWORD` (migrate,
`bootstrap-logins`, tests) and `AGENTGUARD_CONSOLE_DATABASE_URL` (console only, login `console_app`).
Integration tests `test_console_accounts.py`, `test_console_roles.py`.

**Sign-in and sessions (TASK-042)**, `docs/ARCHITECTURE.md` ("Sign-in and sessions"), ADR-004
Amendment 4. One rule, `domain/sessions.session_refusal`, applied by the console (`app._admit`) and by
the gateway (`persistence/console_sessions.py`, `api/console.require_console_caller`); never a second
copy. A route's `Auth` in the matrix decides its admission: mount a page with a session through
`app._route`. The console passes the reviewer's status as `JUDGED_BY_GATEWAY`: every page for a
`full` session must ask the gateway, whose 401 ends it. A new gateway console route uses the `router`
(both credentials) and `ConsoleCaller`. Every form in a page with a session includes `_csrf.html`,
and every `POST` reads it with `forms.read_post_form`. All failed sign-ins are one answer (403, same
bytes), with one hash and one write; keep it so. SQL only in `console/store.py`; it has no-op
`_pause` points, replaced only by `tests/integration/console_support.PausingStore` (never a hook in
the image). The idle extension locks the row in its own statement first. Settings
`AGENTGUARD_CONSOLE_SESSION_IDLE_SECONDS`/`_ABSOLUTE_SECONDS` only shorten, refused in prod.
Integration `test_console_sessions.py` (marker sweep: a new `console.*` table must join it) and
`test_console_races.py`.

**Inbox and decision screen, read-only (TASK-043)**, `docs/ARCHITECTURE.md` ("The inbox and the
decision screen"), ADR-004 Amendment 5. Gateway: `GET /overview`, `/approvals` (only `pending`),
`/approvals/{id}` under `/internal/v1/console`; SQL in `persistence/console_reads.py`, each route one
`REPEATABLE READ, READ ONLY` transaction, every statement that finds a request filtered by tenant
**and** permitted tools; bodies in `api/console_bodies.py`, signed cursor in `api/console_cursor.py`,
pure facts in `domain/review_facts.py`. A missing fact is `null` plus a reason code in `missing`,
never zero. `T4_CUMULATIVE_PARTS` must keep the terms of `T4_CUMULATIVE_BEFORE` (tested); change
neither alone. Console: **one screen** (`DESIGN_REFERENCE.md` §4, approved; never split it), the list
(372 px) beside the request, stacked at ≤ 880 px: `inbox.html` has the list and the empty state,
`decision.html` extends it with the request; both paths keep the cursor in the row links. Pure `states.py` (state matrix), `formatting.py`, `review.py`; a new reason
code needs a sentence in both languages (the test reads the enums). The total is the gateway's, never
added up in the console. Approve and reject are disabled buttons until TASK-044; the page carries
`data-request-id` and the fingerprint for it. Navigation shows a link only when its page exists.
`/password`: a wrong current password counts for the account only. Integration
`test_console_reads.py`.

**Approve and reject (TASK-044)**, ADR-004 Amendment 6, `docs/ARCHITECTURE.md` ("Approve and
reject"). Gateway `POST /internal/v1/console/approvals/{id}/approve|reject`: body exactly
`{request_id, args_fingerprint}`, scope 404, `ConsoleReadStore.binding` compare (409
`REVIEW_MISMATCH`, nothing written) **before** T2, then `store.review(..., channel=Channel.CONSOLE)`
and `review_answer` (shared with `/v1/approvals`). `channel` is the only T2 change: never pass it
from the API-key route; its catalogue shape `CONSOLE_SHAPE` is limited by `CONSOLE_SHAPE_ACTORS`,
and SQL oracle O9 checks it. Console: `confirmation.py` (HMAC under the session token, context
`ag-console-confirm-v1\n`, 600 s, 5 s skew); every failed check of a decision `POST` is the one
400 "nothing sent" page; one gateway call (20 s), never retried; results read back. The one
script `static/js/console.js` writes no markup and makes no request (tested); every page works
without it.

**Browser tests (TASK-040)**, `docs/BROWSER_TESTS.md`: `tests/browser/`, run only by
`bash scripts/console-browser --docker "sudo docker" [--out DIR] [--keep]` (owner and CI; **agents
never run it**: it uses Docker; other stacks must be down). Not in `testpaths`: a new test folder
must be added there. The suite imports Playwright/axe only inside fixtures and tests, so
`tests/unit/test_browser_suite.py` can collect it without them. Group `browser` is never in `dev` nor
a service image. Every test runs in es and en; page tests in all 16 views (`every_view`), theme set by
the form `POST`. The `visit` fixture fails a test on any CSP violation. Chromium has `--no-sandbox`
in this container only (accepted residual); no custom seccomp profile, capability, port or secret.
A cookie value, token or password is never asserted on, printed or written to `browser-out/`
(compare digests; type with `Visitor._type`, never `fill`, whose errors repeat the value). Since
TASK-042 the script makes two accounts (`browser-es`, `browser-en`) and passes their passwords on
stdin; sessions last 60 s there; the suite makes 20 failed sign-ins and must stay below 30. Since
TASK-043 it also makes refund requests through the gateway's API (`scripts/console-browser-requests`,
keys on stdin, never SQL); an approval lasts 15 minutes, so tests with `_review_` in their name run
early (`conftest.py`).

Checkpoint 1 held 2026-12-13 on `51c8fe7` (APTO CON CORRECCIONES). Plan TASK-039 to TASK-052, checkpoint 2 after TASK-044 and 3
after TASK-051 (`docs/ROADMAP.md`, "Phase 5 — v0.2"; the review result cites the old numbers: add
one). Each task meets its rows of "Checkpoint 1 conditions by task" there. A deviation from the
ADR is an amendment to it, never a silent change. The implementer keeps:
- **The console decides nothing.** Approve/reject only through the gateway's existing T2 and
  dispatch; the gateway derives reviewer and tenant from the live session, and no request has an
  identity field. The console has no grant on core tables, no executor token, and never imports
  `agentguard.persistence`, `agentguard.executor` or `agentguard.api`.
- T1–T4, R, the reconciler, revocation and their lock order do not change (only the additive
  `channel` audit key on console decisions). The sealer stays outside those transactions, and
  finds events by anti-join, never by `id > last`.
- **No inline script or style in templates** (enforced by `test_console_templates.py`), no CDN, no third-party request; every task works without
  JavaScript. No `GET` makes a decision or changes a request, approval, account or policy (a
  user-initiated one may slide the idle expiry); every `POST` checks the exact `Origin` and, with
  a session, the form token.
- **Local only** (DR-01): the origin is `http://127.0.0.1:<port>` or `http://localhost:<port>`;
  anything else, HTTPS included, refuses to start (exit 2); published on `127.0.0.1` only. Every
  listener on that host name, on any port, is trusted: never claim isolation from it.
- **Cookie** `ag_console`: host-only, `Path=/`, `HttpOnly`, `SameSite=Strict`, no `Secure`, cleared
  with the same attributes; **duplicate cookie = no session**; exact `Host`; forwarded headers
  never trusted. Theme: `POST` + cookie `ag_theme`; no `localStorage`.
- **Credential generation** (DR-02): reset, disable and password change bump
  `accounts.credential_generation` and revoke every session in one transaction under the account
  row lock; a session is valid only for its own generation. Verify passwords outside locks, then
  re-check under the lock. Lock order account → sessions; **no account or session lock across T2
  or the dispatch**.
- **Confirmation token** (DR-03): HMAC bound to session, account, approval, request, fingerprint and
  verb, 10 minutes; the gateway body is exactly `{request_id, args_fingerprint}`, checked before T2
  (409 `REVIEW_MISMATCH`).
- **Audit page** (DR-04): the gateway's summary has counts and the operator's verification record
  only, never payloads; never "intact" or green because of a seal or a record.
- **Visual contract**: `docs/design/v0.2/DESIGN_REFERENCE.md` as amended by `AMENDMENTS.md` there;
  never edit the owner copies in that folder.
- **Every string is untrusted and escaped**: autoescape on, no `safe`, no `Markup`, no HTML in
  translations.
- **Both languages (es, en) in every UI test**; same keys in both catalogues; every reason code
  translated.
- Results are read back from the gateway, never assumed; `UNKNOWN` is never shown as "nothing was
  refunded"; a decision is never re-sent automatically.
- Never log passwords, session or form tokens, typed login names, customer names, amounts or drafts.
- The checkpoint key never enters a container, the database or the repo; agents never run the
  checkpoint or browser owner scripts.

## Operator roles (TASK-020; `docs/ARCHITECTURE.md`, "Operator CLI → role")
Every operator CLI connects with the owner URL and runs `SET LOCAL ROLE` first in each
transaction (`agentguard.persistence.roles`); a refused role → fixed line, exit 1, nothing done.

| CLI | Role |
|---|---|
| `agentguard.cli.audit trace` | `agentguard_auditor` (read only) |
| `agentguard.cli.keys issue \| revoke` | `agentguard_key_admin` |
| `agentguard.cli.revoke policy \| action` | `agentguard_policy_admin` |
| `agentguard.cli.reconcile run` | `agentguard_gateway` |
| `agentguard.cli.accounts create \| disable \| reset` | `agentguard_console_admin` |
| `agentguard.cli.accounts purge` | `agentguard_console_purge` |
| `alembic`, `agentguard.cli.db bootstrap-logins`, `agentguard.seed` | owner (no switch) |

## Demo profile, CI, smoke and evidence
- Launcher: both services start with `python -m agentguard.serve gateway|executor`
  (`agentguard.logging_config`, own access line; never the `uvicorn` CLI). `docs/LOGGING.md`.
- Demo overlay (owner-run, `docs/DEMO.md`): `compose.yaml` + `compose.demo.yaml` +
  `--env-file .env.demo` (`python3 scripts/gen-demo-secrets`; agents never run it or read
  `.env.demo`); `AGENTGUARD_ENV=prod`; service `agent-sandbox` (profile `demo`; `agent-net` only since TASK-031)
  hosts the isolation probe `python -m agentguard.demo.isolation_probe` (checks a–i, JSON lines).
  TASK-023 (R03): with `--gateway-ip --db-ip --executor-ip` (IPs only, else exit 2) it adds
  j `gateway_ip_reachable` (must connect), k `db_ip_unreachable`, l `executor_ip_unreachable`
  (must fail), m `docker_api_unreachable` (default gateway from `/proc/net/route`, 2375/2376),
  n `agent_not_reviewer` (agent key → 403 on `/v1/approvals`); `--positive-control --db-ip
  --executor-ip` runs only p1 `db_ip_listening`, p2 `executor_ip_listening` (from `migrate`,
  backend). Fixed codes `CONNECTED|TIMEOUT|REFUSED|UNREACHABLE|OTHER_ERROR` (OTHER_ERROR fails
  both ways); never prints an IP. Owner script (stdlib, never run by agents):
  `python3 scripts/demo-isolation-check --docker "sudo docker" [--evidence FILE]` on the
  running demo (`docs/DEMO.md` step 7): IPs via `compose ps -q` + `docker inspect`, network
  names and topology via `compose config`; positive control, then the sandbox; probe lines +
  `{"check":"summary",…}`; exit 0 only if p1, p2, a–n all PASS; `.env.demo` existence only;
  `--evidence` never overwrites (exit 2); never `up`/`down`.
  Before any probe run the sandbox image must be rebuilt (`--profile demo build agent-sandbox`,
  `docs/DEMO.md` step 5): `up --wait app` and `ag-check test` do not rebuild it (D3, TASK-024).
- Evidence folder `docs/evidence/`: owner-run results per gate, no secrets
  (`2026-12-09_C7_isolation_probe.md`; C8 per `docs/RELEASE_CHECKLIST.md`).
- CI `.github/workflows/ci.yml` (`docs/CI.md`): jobs `verify`, `integration`, `smoke`,
  `browser` (TASK-040, not a required check yet), `secret-scan`; `permissions: contents: read`; no `secrets.`; actions pinned to full SHAs
  with `# vX.Y.Z` (TASK-033); Dependabot weekly. `tests/unit/test_ci_workflow.py` guards it.
  TASK-025: `defaults: run: shell: bash` (`-eo pipefail`), `set -o pipefail` first in every piped
  `run:`, substitutions only as `v="$(cmd)"`; `exit-codes.txt` of runs #1–#11 is not proof (JUnit/logs are).
- Smoke `scripts/smoke` (stdlib, owner/CI only): real gateway → executor over TCP; keys in memory
  only; one JSON line per step; `down -v` always. Unit-tested with fakes (`test_smoke_script.py`).
  Likewise `scripts/demo-isolation-check` (`test_demo_isolation_check_script.py`).
- Secret scan config `.gitleaks.toml`: allowlist exactly `KNOWN_DEVELOPMENT_SECRETS` + the
  `dev-only-` marker (`tests/unit/test_gitleaks_config.py`); never widen it.
- Regressions `tests/regressions/` (unit, in `make verify`): the auditors' reproductions; only
  names that also exist in the old commit they are proven against (`82b59b1`, `071c378` for
  `test_review2_reproductions.py`). `tests/regressions_db/` (integration, PostgreSQL): the same rule,
  proven with `scripts/regression-proof-db`; fixtures bound from `tests.integration.conftest`.
- Stress evidence: `AGENTGUARD_EVIDENCE_DIR` → the stress test writes `stress.json`
  (`tests/stress_evidence.py`).

## Services and settings
- `app` (gateway, `agentguard.main:create_app`) connects as `gateway_app`; `executor`
  (`agentguard.executor.main:create_app`, port 8001, not published) as `executor_app`.
  Both run via `python -m agentguard.serve gateway|executor` (shared dict log config,
  Uvicorn access log off, own access line; never the `uvicorn` CLI). `docs/LOGGING.md`.
- `AGENTGUARD_DATABASE_URL` = the service's own login; `AGENTGUARD_ADMIN_DATABASE_URL` =
  migration owner (migrations, seed, CLIs). `AGENTGUARD_EXECUTOR_TOKEN` (≥ 32 chars) is
  required by both services; `AGENTGUARD_GATEWAY_DB_PASSWORD` / `AGENTGUARD_EXECUTOR_DB_PASSWORD`
  by `bootstrap-logins`. `AGENTGUARD_APPROVAL_TTL_SECONDS` (default 900, 60–86400, else
  startup fails) is an approval's deadline for the effect to commit. `AGENTGUARD_RECONCILE_GRACE_SECONDS`
(default 60, 0–3600, else settings fail) is the reconciler's grace after a grant expiry or an
undispatched `AUTHORIZED` request. `AGENTGUARD_ENV` (`dev` | `test` | `prod`, default `dev`);
`AGENTGUARD_TEST_HOOKS=1` (pause points, `agentguard.testing.hooks`) only with `AGENTGUARD_ENV=test`,
else the gateway, executor and every CLI refuse to start; integration tests set both via monkeypatch.
`AGENTGUARD_DEBUG=true` only with an explicit `AGENTGUARD_ENV=dev|test`, else both apps refuse to start.
No secret defaults in code; fake dev defaults only in `compose.yaml`. With `AGENTGUARD_ENV=prod`
a development secret is refused at startup (`KNOWN_DEVELOPMENT_SECRETS`, `dev-only-*`, too short):
the apps' token and DB URL, `bootstrap-logins`' login passwords, and the owner URL's password in
alembic, `bootstrap-logins`, the seed and every operator CLI (`ADMIN_SECRETS`, exit 2).

## Endpoints
- `GET /healthz` — liveness, never touches the DB.
- `GET /readyz` — `SELECT 1`; 503 `application/problem+json` when the DB is unreachable.
- `GET /v1/whoami` — the authenticated principal.
- `POST /v1/actions` (Idempotency-Key) — decide, persist; a new `allow` is executed before
  the response (final state reported); `require_approval` creates a PENDING approval in the
  same transaction; `GET /v1/actions/{id}` (never a result).
- Read-only tools (`orders.read`; `read_only` in `TOOL_SPECS` and `tool_definitions`, 0010):
  a new `allow` is served by the gateway in transaction R (no grant, no executor) and the
  body adds `"result": {id, status, currency, total_minor, refunded_minor}`; `null` when
  nothing was served. A replay (200) returns the stored state only, `result` always `null`,
  nothing read or written (H01, TASK-014); fresh data needs a new key. Results are never
  persisted, logged or audited (`action.read_served` is `{request_id, reason_code}`).
  No `require_approval` rule for a read-only tool (B03: invalid policy, T1 `POLICY_INVALID`).
- Cumulative contract (ROADMAP decision 2026-12-09, TASK-022; exact formula ADR-002 "T4 re-check",
  wording F02/TASK-027): at T4 = refunds already executed **by reservations earlier in
  `reservation_seq` order** (`refunded_minor` minus later reservations' refunds) + amounts of
  earlier reservations still in flight + own amount (`action_requests.reservation_seq`, 0014:
  sequence drawn by the T1 insert under the order lock, NOT NULL, UNIQUE, immutable; never
  `(created_at, id)`). E.g. a later reservation paid first: its refund is not in the earlier one's
  prefix. Not an instantaneous global cap; the absolute refundable balance is still enforced in
  T4. T1, by contrast, counts every existing reservation and refund on the order (all of
  `refunded_minor` + every in-flight reservation + own amount) under the order lock. T4, after
  the bound and balance checks, re-evaluates the request's own immutable policy version (id + sha256
  under the lock) with it (`reevaluate_for_execution`): stricter (`allow < require_approval < deny`)
  → `FAILED POLICY_STRICTER_AT_EXECUTION`, no effect; same or less strict never relaxes; errors →
  `INTEGRITY_ERROR`. Lock order unchanged.
- Intent client (`agentguard.client.intent`): a 200/201 is trusted only if its body decodes, parses
  strictly (`parse_strict_json`: no duplicate keys at any depth, no `NaN`/`Infinity`, no fraction;
  canonical form not required) as a JSON object with a UUID string `id` and `state` in
  `agentguard.domain.actions.PUBLIC_STATES` (F01, TASK-027); otherwise `INVALID_RESPONSE`, same key
  and body bytes, `NotConfirmed`. Only httpx errors are caught; unknown exceptions propagate (the
  Phase 4 orchestrator recovers with the same persisted key, criterion P4-A2).
- Reviewer keys only (agent keys → 403): `GET /v1/approvals?status=&limit=&after=`,
  `GET /v1/approvals/{id}` (arguments = stored canonical form), `POST /v1/approvals/{id}/approve`
  (T2, then executed before the response) and `/reject` (body empty or `{}`). Other tenant,
  unknown id or tool not permitted → identical 404.
- Executor only: `POST /internal/v1/executions` `{"grant_id"}` with the service token.
- Every response carries `X-Correlation-Id` (the action request's id on action routes and
  approval decisions, else the inbound or a generated one); logs carry it too.

## Invariants
- No secrets in the repo; `.env` / `.env.local` are never read or committed.
- `audit_events` is append-only (0008 triggers, owner included); every `event_type` is in
  `agentguard.domain.audit.CATALOGUE`; no argument values, keys or tokens in payloads or logs;
  every payload value has its shape (`validate_payload_values`).
- Logs: fixed text + `type(exc).__name__` only (no `exc_info`, `.exception`, exception text;
  AST-tested); never raw path, query, headers or body. Errors: fixed problem+json only.
- No `eval`/`exec`; no wildcard CORS; debug off by default.
- No lint/type weakening: no global ignores, no `ignore_errors`, no blanket `noqa`/`type: ignore`.
- `db` publishes no ports; `app` binds 127.0.0.1 only; no bind mounts, privileged,
  host networking or `cap_add` in compose.
- Dependencies change only via `pyproject.toml` + `uv lock`; images stay pinned.

## Working rules
- One task per session.
- The report `REPORT_TASK-NNN.md` becomes the commit message: its **first line starts with
  `TASK-NNN:`** (never "REPORT").
- No commits, pushes or docker.
- `compose.yaml`, `Dockerfile`, `.dockerignore`, `Makefile`, `pyproject.toml` only via Write/Edit.
- Keep the sandbox-placeholder block at the top of `.gitignore` unchanged.
