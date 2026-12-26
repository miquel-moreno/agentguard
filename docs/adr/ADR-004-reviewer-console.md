# ADR-004: v0.2 — the reviewer console, audit sealing and the Policy Lab

Status: **Accepted (with Amendments 1 to 6)** · Date: 2026-12-13 · Proposed by: the Tech Lead's
brief (TASK-037) and the implementer's analysis · Base: `c4d301a` (`v0.1.1`) · Reviewed at
checkpoint 1 on `51c8fe7`: **APTO CON CORRECCIONES**
([result](../audits/2026-12-13_v0.2_design_review_result.md)). Amendment 1 (TASK-038)
writes the blocking corrections DR-01 to DR-06 into the sections they change; each changed
paragraph is marked `(Amendment 1, DR-xx)`. DR-07 to DR-14 are acceptance criteria of the
tasks that implement them (`docs/ROADMAP.md`, "Checkpoint 1 conditions by task").
Amendment 2 (TASK-039) closes the question of the History filters. Amendment 3 (TASK-041) adds
the purge role and its retention. Amendment 4 (TASK-042) records how sign-in and sessions read
§5 to §7. Amendment 5 (TASK-043) does the same for the read routes, the inbox and the decision
screen, and Amendment 6 (TASK-044) for approve and reject.

Inputs: the external reviewer's vision
([`2026-12-12_v0.2_product_vision.md`](../audits/2026-12-12_v0.2_product_vision.md), an
input and not a decision), the post-release review
([`2026-12-12_v0.1.0_post_release_review_result.md`](../audits/2026-12-12_v0.1.0_post_release_review_result.md),
§3: the UI is a new trust boundary and inherits no approval from the core), the Product
Owner's decisions of 2026-12-12/13, ADR-001, ADR-002 and ADR-003.

Everything below is **planned**, except what `docs/STATUS.md` records as done (the console
skeleton, TASK-039; its browser tests, TASK-040; the reviewer accounts, TASK-041; sign-in and
sessions, TASK-042; the inbox and the decision screen, read-only, TASK-043). Names of tables, routes, roles and modules are the
contract the implementing tasks follow; a deviation is an amendment to this ADR.

## 1. Context

v0.1 has a reviewer API and no screen. The person who approves a refund uses `curl` and a
key. v0.2 gives that person a console, and gives a technical reader evidence that the
audit trail was not edited afterwards.

### Product decisions (Product Owner, 2026-12-12/13)
1. v0.2 is the version presented publicly, to two audiences equally: a technical reader,
   and a **non-technical small-business reviewer** in a Spanish-speaking SME.
2. Order: the **reviewer console first**, audit integrity second, a small read-only
   Policy Lab third. The Policy Lab is cut before the console's security is weakened.
3. Spanish and English from the first screen.
4. Synthetic data only: no real payments, no real customer data, no production claim.
5. The public name **Actarven** ("formerly AgentGuard") is applied at the v0.2
   publication, to the repository and the README brand only. Packages, environment
   variables, database roles and migrations keep their names. This ADR renames nothing.
6. The visual direction comes from the Tech Lead's prototypes and the Product Owner's
   choice. This ADR fixes structure, states and contracts, not colours. Chosen and closed on
   2026-12-13: **Ledger + Brief**,
   [`DESIGN_REFERENCE.md`](../design/v0.2/DESIGN_REFERENCE.md) as amended by
   [`AMENDMENTS.md`](../design/v0.2/AMENDMENTS.md).

Decided by the Product Owner on 2026-12-13, as recorded in the checkpoint 1 result, §0
(Amendment 1):

7. One-hour approval window **in the demo only**, as configuration; the default of 900
   seconds remains. Notifications are deferred until after v0.2. A longer demo deadline
   changes no T4 timing semantics.
8. Spanish uses the informal `tú`, and Spanish is the fallback language.
9. Rejection without a reason.
10. Tenant-wide refund history, including automatic decisions and synthetic customer names,
    **subject to reviewer tool permission**.
11. Local-only demonstration, with a recorded walkthrough in the README.

### Facts in the code that shape the design
1. **Today's reviewer API cannot fill the screen P6 asks for.** `GET /v1/approvals/{id}`
   returns the arguments, agent, reason code, rule and policy version id. It has no
   customer, order total, cumulative amount, policy version number or deciding reviewer,
   and there is no route for history, a timeline or counts. New read routes are needed.
2. **The agent's free-text `reason` never reaches the gateway.** ADR-003 D3 keeps it in
   the agent's journal, and `refund.create` refuses unknown fields. The console therefore
   has **no agent or model free text to show**, and v0.2 does not add any. The escaping
   rules (section 9) still apply to every string.
3. **The request row stores the decision's reason code, not the outcome's.** Why an
   approved request failed (`POLICY_STRICTER_AT_EXECUTION`, for example) is only in its
   terminal audit event.
4. **`audit_events.id` is a sequence.** Ids are drawn at insert and become visible at
   commit, so a lower id can appear after a higher one. A sealer that remembers "the last
   id I saw" would miss events for ever (section 12).
5. **An approval lives 15 minutes by default** (`AGENTGUARD_APPROVAL_TTL_SECONDS`, 900),
   and v0.2 sends no notification. The demo configures one hour (decision 7).

## 2. Decisions

| Id | Decision | Against the Tech Lead's position |
|---|---|---|
| P1 | The console is a separate process, image, login and set of networks | Kept |
| P2 | The console decides nothing; approve and reject run the gateway's existing T2 and dispatch. The gateway derives the reviewer **from the live session itself** | Kept (A), **strengthened**: the console does not assert a principal |
| P3 | Local, operator-provisioned accounts; Argon2id; opaque server-side sessions | Kept, with parameters |
| P4 | The audit trail is sealed by a separate operator command, off the hot path, with signed checkpoints | Kept, with one correction: events are found by anti-join, not by a high-water id |
| P5 | Read-only, synthetic Policy Lab, evaluated inside the console process by the pure domain code | Kept |
| P6 | Every screen has a defined state matrix; results are always read back from the gateway | Kept |

### P1 — A separate process with its own trust boundary
A new service `console` (FastAPI, server-rendered Jinja2, a few lines of progressive
JavaScript, no SPA, no CDN). It is the only component that handles browsers, cookies and
passwords. The gateway gets no cookie, session-writing or HTML code.

**The vision differs:** it prefers "same-origin reviewer routes and no additional public
service unless the ADR justifies it". The justification: the gateway holds the executor
token, can write approvals and grants, and is reachable from the agent's network. A
template injection, a session bug or a vulnerable HTML dependency in that process would
sit next to those powers and within the agent's reach. In a separate process the same bug
has only the powers of section 4.

Rejected: console routes inside the gateway (above); a single-page application (a second
toolchain and a token in the browser, for screens that are lists and forms); a third
"review gateway" process that holds only the reviewer routes (see P2).

### P2 — Who decides, and how the gateway knows the reviewer
Three options were compared.

| | (A) Console asserts the principal | **(A+) Session-bound (chosen)** | (B) Console runs the transactions |
|---|---|---|---|
| Console sends | Service token + reviewer id + tenant | Service token + **the browser's session token**; no reviewer, tenant or role field exists | Nothing: own SQL |
| Gateway derives the reviewer from | The console's word, checked for existence and role | **Its own lookup of a live session row** | — |
| Grants the console needs | None on core tables | None on core tables | T2 and T3's writes: `approvals`, `action_requests`, `execution_grants`, `audit_events` |
| Executor token in the console | No | No | **Yes** |
| A console bug that mixes up two reviewers | Acts as the wrong reviewer | Refused or correct: the session decides | Acts as the wrong reviewer |
| Service token stolen, nothing else | **Acts as any reviewer of any tenant** | Useless without a live session | — |
| Sign-out, expiry, disabled account | Enforced by the console only | **Enforced by the gateway too** | Enforced by the console only |
| Console fully compromised | Any reviewer of any tenant, within T2's rules | Any reviewer **with a console account**, within T2's rules | Any state the gateway role can write, and direct executor calls |
| Decision paths to audit | One | One | Two |

**Chosen: A+.** Every call carries the console's service token
(`Authorization: Bearer <AGENTGUARD_CONSOLE_TOKEN>`, generated from 256 random bits
(Amendment 1, DR-10), at least 32 characters, compared in constant time, like the
executor's) and the session token (`X-Console-Session`). The
gateway hashes the session token, reads the session, account, reviewer and tenant in one
query, and builds the same `Principal` object the API-key path builds. From there the
code is the existing one: `ApprovalStore.review` (T2) and `Dispatcher.run` (T3, executor).

**Confused deputy.** The classic failure is a trusted front end passing on an identity
that the attacker chose. Here there is nothing to choose: the request schema has no
identity field, and the gateway refuses unknown fields. Credentials are not
interchangeable in either direction: console routes accept no API key, and
`/v1/approvals`, `/v1/actions` and the executor accept neither the console token nor a
session token.

**What remains.** A fully compromised console can do what its users could do, and can
make itself one of them: it can overwrite a password hash and insert a session (section
4), and it can show a reviewer one thing while submitting another. It can **not** act as
an agent or operator, approve for a tenant or tool the reviewer has no permission for,
approve twice, approve after the deadline, change arguments, bypass T4, read the executor
token or write a core table. v0.2 does not claim "what you see is what you sign" against
a compromised console.

**Admission** (Amendment 1, DR-02). The gateway's session check (section 6, "Credential
lifecycle") runs in the authentication dependency, before T2, exactly like an API key today,
and it is the **admission point** of a decision. A sign-out, reset or disabled account that
commits after it does not cancel an admitted T2 (the semantics of T19 for keys). No account
or session lock is held across T2 or the dispatch. T2 and T4 keep their own checks: T2
re-checks, under its locks, that the reviewer is active and permitted for the tool.

**Alternative not chosen.** The console routes live in the gateway process, whose port is
also reachable from `agent-net`. An agent can therefore *send* to them and gets 401 (256-bit
token). A separate `review-gateway` process on its own network would remove that
reachability, at the price of a second process with the same database role and executor
token: it would move the powers instead of reducing them. Checkpoint 1 agreed with A+, with
conditions (DR-01 to DR-03, DR-10).

### P3 to P6
Sections 6 (accounts and sessions), 12 (sealing), 13 (Policy Lab) and 8 (states).

## 3. Architecture

```
 reviewer's browser                                     user ─► demo agent (caged)
        │  127.0.0.1:8002, HTML forms, session cookie            │ agent key
        ▼                                                        │ (agent-net)
 ┌─ console ───────────────┐  console-gw (internal)              ▼
 │ pages, accounts,        │  service token + session token  ┌─ gateway ───────────────┐
 │ sessions, Policy Lab    ├────────────────────────────────►│ derives the reviewer    │
 │ role agentguard_console │  /internal/v1/console/*         │ from the session, then  │
 └───────────┬─────────────┘                                 │ T2 ─► T3 (unchanged)    │
             │ console-db (internal)                         └──────┬──────────┬───────┘
             │ schema `console` only                                │ backend  │ grant id
             ▼                                                      ▼          ▼
 ┌─ PostgreSQL ─────────────────────────────────────────────────────────┐  executor (T4)
 │ console.*  │  core tables  │  audit_events (append-only)  │ audit_seals │◄────┘
 └────────────────────────────────────────┬─────────────────────▲───────┘
                                          │ reads               │ appends seals
                                          └──► sealer (operator command) ──┘
                                                     │ export (events + seals)
                                                     ▼
              owner's host: offline verifier ─► signed checkpoint (Ed25519 key here only)
```

| Process | Port | Networks | Login → role |
|---|---|---|---|
| `console` (new) | `127.0.0.1:8002` | `console-front` (not internal, console only, to publish the port), `console-gw`, `console-db` (both internal) | `console_app` → `agentguard_console` |
| `app` (gateway) | `127.0.0.1:8000` | as today, plus `console-gw` | `gateway_app`, unchanged |
| `executor` | unpublished | `backend`, unchanged | unchanged |
| `db` | unpublished | `backend`, plus `console-db` | — |
| `console-admin` (one-shot, profile `tools`) | none | `console-db` | owner URL, then `SET LOCAL ROLE agentguard_console_admin` |

- **v0.2 supports only the local profile** (Amendment 1, DR-01). `AGENTGUARD_CONSOLE_ORIGIN`
  must be `http://127.0.0.1:<port>` or `http://localhost:<port>`. Any other value, **HTTPS
  included**, refuses to start (exit 2, fixed line). A non-loopback deployment is not
  authorized in v0.2. The published port is bound to `127.0.0.1` only, and a test pins it.
- **The trust boundary of that profile** (Amendment 1, DR-01). Cookies are scoped by host,
  not by port. So **every listener on the console's host name, on any port, is trusted**: if
  the browser visited it, it would receive the session cookie and could replay it to the
  console from a plain HTTP client, which no Origin rule constrains. The Origin and CSRF
  checks stop cross-site *writes*; they do not stop that disclosure. We claim no isolation
  from hostile same-host listeners, and a dedicated port or host name alone is not claimed
  as protection. The README and `DEMO.md` will tell the owner to use a dedicated browser
  profile for the console, and not to browse other local services on `127.0.0.1` or
  `localhost` during a session.
- The console is **never** on `agent-net`, `egress`, `frontend` or `backend`, so it has no
  route to the executor and the agent has none to the console.
- Its container follows the sandbox's hardening: uid 10001, read-only root, tmpfs `/tmp`,
  no capabilities, `no-new-privileges`, no volume.
- Image target `console`: `--no-dev --group console` (candidates: `jinja2`,
  `argon2-cffi`, `tzdata`). The runtime and agent images never install that group; a test
  pins it, as for the `agent` group. Versions and licences are checked in the task that
  adds them.
- Code in `src/agentguard/console/`. An AST guard allows it to import `agentguard.domain`
  and the shared logging, correlation and problem helpers, and **forbids**
  `agentguard.persistence`, `agentguard.executor` and `agentguard.api`.
- Started by `python -m agentguard.serve console`. Uvicorn's proxy-header handling is off.
- New settings: `AGENTGUARD_CONSOLE_TOKEN` (gateway and console),
  `AGENTGUARD_CONSOLE_DB_PASSWORD` (`bootstrap-logins`), `AGENTGUARD_CONSOLE_ORIGIN`,
  `AGENTGUARD_CONSOLE_TIMEZONE` (default `Europe/Madrid`). Development values join
  `KNOWN_DEVELOPMENT_SECRETS` and are refused under `AGENTGUARD_ENV=prod`. Without a
  console token the gateway does not mount the console routes: the v0.1 stack runs as is.

## 4. Database roles and grants

Migration `0015_console` creates schema `console`, its tables and two roles (and a third, for
the purge: Amendment 3).

| Role | Grants (complete list) | Deliberately absent |
|---|---|---|
| `agentguard_console` (the running console) | `USAGE` on schema `console`; `accounts`: `SELECT` of every column, `UPDATE (password_hash, must_change_password, initial_password_expires_at, password_changed_at, credential_generation)` (the last one for the password change; Amendment 1, DR-02); `sessions`: `SELECT`, `INSERT`, `UPDATE (idle_expires_at, revoked_at, revoke_reason)`; `sign_in_throttle`: `SELECT`, `INSERT`, `UPDATE`; `security_events`: `INSERT`, `USAGE` on its sequence | **Any privilege on any table in `public`**; creating, disabling or re-binding an account; any `DELETE`; reading or changing `security_events` |
| `agentguard_gateway` (added) | `USAGE` on schema `console`; `SELECT (id, tenant_id, reviewer_id, status, must_change_password, credential_generation)` on `accounts`; `SELECT (id, account_id, token_hash, kind, credential_generation, idle_expires_at, absolute_expires_at, revoked_at)` on `sessions` (Amendment 1, DR-02); with 0016, `SELECT (tenant_id, seq, event_id, sealed_at)` on `audit_seals` and `SELECT` on `audit_verifications` (Amendment 1, DR-04) | The password hash; any write in schema `console`; the seals' digests; any write on `audit_seals` or `audit_verifications` |
| `agentguard_console_admin` (account CLI) | `USAGE` on both schemas; `SELECT` on `tenants`, `reviewer_principals`; `accounts`: `INSERT`, `SELECT` of every column but the hash, `UPDATE` of status, password columns and `credential_generation` (Amendment 1, DR-02); `sessions`: `SELECT (id, account_id, revoked_at)`, `UPDATE (revoked_at, revoke_reason)`, `DELETE` of expired rows; `sign_in_throttle`: `SELECT`, `UPDATE`, `DELETE`; `INSERT` on `audit_events` and its sequence | Reading a hash back; reviewer permissions; anything on requests, approvals, orders |

The gateway's new reads are column-level, so a hash cannot reach its process by mistake.
The two capabilities that give a compromised console its power are visible in the table:
`UPDATE (password_hash)` (needed to change one's own password) and `INSERT` on `sessions`.
PostgreSQL cannot express "only the signed-in account" without per-request context
(row-level security, deferred in `GUARANTEES.md`).

### Tables in schema `console`

| Table | Columns |
|---|---|
| `accounts` | `id uuid` PK; `tenant_id uuid`, `reviewer_id uuid` (composite FK to `reviewer_principals(tenant_id, id)`, **unique**: one account per reviewer); `login_name text` (`^[a-z0-9][a-z0-9._-]{2,63}$`, unique across tenants); `password_hash text` (Argon2id PHC string); `status text` (`active`/`disabled`); `must_change_password boolean`; `initial_password_expires_at timestamptz null`; `credential_generation bigint NOT NULL DEFAULT 1` (Amendment 1, DR-02); `created_at`, `password_changed_at` |
| `sessions` | `id uuid` PK; `account_id uuid` FK; `token_hash char(64)` unique (SHA-256 of the 256-bit token); `kind text` (`full`/`password_change`) and `credential_generation bigint NOT NULL`, the account's generation when the session was issued (Amendment 1, DR-02); `created_at`; `idle_expires_at`; `absolute_expires_at`; `revoked_at null`; `revoke_reason text null` (`SIGN_OUT`, `ROTATED`, `PASSWORD_CHANGED`, `ACCOUNT_DISABLED`, `ACCOUNT_RESET`) |
| `sign_in_throttle` | `kind text` (`account`/`source`), `key_hash char(64)`, PK both; `consecutive_failures int`; `blocked_until timestamptz null`; `updated_at` |
| `security_events` | `id bigserial` PK; `occurred_at`; `event_type`; `account_id uuid null`; `tenant_id uuid null`; `reason_code`; `correlation_id uuid`. Append-only by the same triggers as 0008. The login name that was typed is **never** stored (people type passwords into the wrong field) |

A trigger keeps `accounts.tenant_id`, `reviewer_id` and `login_name` immutable: an account
is never re-bound to another person. `audit_seals` and `audit_verifications` (migration
0016) are in section 12.

## 5. The console ↔ gateway contract

All routes are under `/internal/v1/console`, JSON, with the two credentials of P2.

| Method and path | Purpose | Notes |
|---|---|---|
| `GET /session` | Who is signed in: tenant name, reviewer name, permitted tools | Called right after sign-in; a disabled reviewer fails here |
| `GET /overview` | Counts: pending, decided in the last 24 h by state, needing an operator | Same tenant and tool filter as the lists |
| `GET /approvals?status&after&limit` | The queue | Same filters as `/v1/approvals`, but ordered by `(expires_at, id)` with a scoped keyset cursor (Amendment 1, DR-08). `/v1/approvals` keeps its own order |
| `GET /approvals/{id}` | The decision screen's data (below) | One `REPEATABLE READ, READ ONLY` transaction |
| `POST /approvals/{id}/approve`, `/reject` | The existing T2, then the existing dispatch | Body exactly `{"request_id": "<uuid>", "args_fingerprint": "<64 hex>"}` (Amendment 1, DR-03) |
| `GET /requests?state&after&limit` | History: every request of the tenant for the reviewer's permitted tools | **New visibility** for reviewers: also requests that were allowed or denied automatically |
| `GET /requests/{id}` | One request, its timeline and the verifier's verdict | `verify_chain` and `verify_request_evidence`, run by the gateway |
| `GET /policy` | The published policy version: number, sha256, document | For the Policy Lab |
| `GET /audit/summary` | Seal counts and the latest operator verification record of the session's tenant (section 12, "The audit read model") | Counts and numbers only, **never event payloads** (Amendment 1, DR-04) |

`GET /approvals/{id}` returns, besides today's fields:

```json
{
  "args_fingerprint": "…",
  "customer": {"name": "Ben Example"},
  "order": {"total_minor": 12000, "refunded_minor": 0, "currency": "EUR"},
  "policy": {"version": 1, "rule_id": "refund-require-approval", "status": "published"},
  "cumulative": {
    "at_request": {"amount_minor": 6000, "observed_at": "…"},
    "now": {"refunded_before_minor": 0, "in_flight_before_minor": 0,
            "own_minor": 6000, "total_minor": 6000, "observed_at": "…"}
  },
  "decided": null,
  "outcome_reason_code": null
}
```

- `at_request` is the immutable value T1 decided on; `now` is the contractual reservation
  prefix (ADR-002 "T4 re-check"), read without locks at `observed_at` (the database
  clock). Its parts come from a new read-only query; a test keeps their sum equal to
  `T4_CUMULATIVE_BEFORE` plus the own amount.
- `now` is **advisory**. T4 computes it again under the order lock and may still refuse.
- `decided` is `{reviewer_name, is_me, channel, decided_at}` once decided.
- `outcome_reason_code` is read from the terminal audit event (context, fact 3).

**Review binding** (Amendment 1, DR-03). An argument fingerprint is not a request identity:
two requests can have identical arguments. A decision is therefore bound to the exact
approval, request, arguments, verb and session that the reviewer confirmed.

1. **The confirmation page** (`GET …/approve` or `…/reject`) issues a confirmation token:

   ```
   HMAC-SHA256(session token, "ag-console-confirm-v1\n" ‖ JCS{account_id, approval_id,
               request_id, args_fingerprint, action, issued_at})
   ```

   `issued_at` is the database clock. The prefix keeps it apart from the CSRF token. It is
   valid for 10 minutes, and never past the approval deadline or the session.
2. **The `POST`** carries the token and its fields. Before forwarding anything, the console
   checks that `action` equals the route's verb, that the ids equal the path's approval and
   its request, that the HMAC verifies (constant time) and that the token is fresh. Any
   failure is a fixed 400 page, and nothing is sent.
3. **The gateway** receives exactly `{"request_id", "args_fingerprint"}`. It scopes the
   approval by the session's tenant and permitted tools, then checks that both values match
   the stored ones, before T2. A mismatch is 409 `REVIEW_MISMATCH` and nothing changes.
   There are still no reviewer or tenant fields.
4. **Replaying** the exact confirmation reaches the existing one-shot T2, which refuses it.

The session bound holds because the key is the session token and the session is checked
first. The deadline bound holds because T2 judges the deadline under its locks: a fresh
token gives no right to decide after it, and the reviewer then sees "Expired". This defends
against form and route mix-ups, **not** against a compromised console.

**Errors.** Bad or missing service token: 401 `UNAUTHORIZED`. Valid token, but no live
session: 401 `SESSION_INVALID`. Another tenant, unpermitted tool, unknown id: the
existing identical 404. The rest is today's problem+json.

**The one change next to T2.** The audit payload of a decision taken through the console
gains one key: `channel: "console"`, set by the gateway. It is a new catalogued shape
(`_T2` plus `channel`) for `action.approved`, `action.rejected`, `action.approval_expired`
and `action.revoked`, on the reviewer T2 branch only. Each event keeps the actor the
catalogue gives it today: the human reviewer for `action.approved` and `action.rejected`,
the service `gateway` for `action.approval_expired` and `action.revoked`, where `channel`
records the channel of the attempt and not a successful approval (Amendment 1, DR-12).
API-key decisions keep today's exact shape, so old chains verify unchanged. No lock, check,
order or state changes.

## 6. Accounts and sessions

**Accounts** are created only by the operator, with
`python -m agentguard.cli.accounts create | disable | reset` in the one-shot
`console-admin` container.

- `create --tenant acme --reviewer reviewer-alice --login alice --operator <name>` binds
  one login to one existing reviewer. It prints a random one-time password **once, on
  stdout**, never through logging. It expires after 24 hours.
- The first sign-in leads only to the "choose your password" page, with a
  `password_change` session that the gateway refuses on every route ("Credential lifecycle"
  below; Amendment 1, DR-02).
- `reset` issues a new one-time password, re-activates a disabled account, clears its
  throttle and revokes its sessions. `disable` blocks sign-in and revokes every session.
  Each also increments the account's `credential_generation` in the same transaction
  (Amendment 1, DR-02).
- Each writes one `audit_events` row (`console_account.created`, `.disabled`, `.reset`;
  actor `operator-cli`; `{account_id, reviewer_id}`), which is then sealed like any other.
- Disabling an account does **not** revoke that reviewer's API key, or the reverse. The
  CLI prints a fixed hint, as the key CLI does today.

**Passwords.** Argon2id through `argon2-cffi`, with RFC 9106's second recommended option:
t = 3, m = 64 MiB, p = 4, 16-byte salt, 32-byte tag. The parameters are written in our code,
not taken from the library's defaults, which may vary by platform; a successful sign-in
rehashes an older setting. Length 15 to 128 characters, following NIST SP 800-63B-4 for a
password used as the only factor; no composition rules, no periodic change, paste and
password managers allowed. A small built-in list refuses common passwords and the login
name. An unknown login verifies against a fixed dummy hash, so both paths cost the same.
At most two hashes run at once; further sign-ins wait up to 5 s, then get the "busy" page.

**Throttling.** Per account: after 5 consecutive failures a wait of 1 minute, doubling to
15. At **100 consecutive failures** the password stops working until an operator `reset`
(NIST's upper bound). Per source address: 30 failures in 15 minutes, then the same wait.
Unknown login names are throttled identically, so the answer reveals nothing. Every
failure reads "The user name or password is not correct", and every wait reads "Too many
attempts. Try again in a few minutes".
- Behind Docker's port publishing every client may appear as one address, so in the demo
  the per-source limit acts as a global one. `X-Forwarded-For` is never trusted.
- Residual: whoever can reach the sign-in page and knows a login name can keep that
  account throttled. Existing sessions are not affected.

**Sessions.**

| Event | What happens |
|---|---|
| Sign-in | A new 256-bit token is always created; a token presented before sign-in is never adopted (no fixation); an older session in that browser is revoked as `ROTATED` |
| Every request | The console checks the session; the gateway checks it again, independently, for every data call |
| Activity | On an authenticated, user-initiated request, `idle_expires_at` moves to now + 30 min, at most once a minute, never past the absolute limit and never backwards (Amendment 1, DR-02) |
| Warning | Every page states when the session ends; with JavaScript, a notice 2 minutes before offers "Stay signed in", which is `POST /{lang}/session/extend` (WCAG 2.2.1; Amendment 1, DR-06) |
| Absolute limit | 8 hours after sign-in, whatever the activity |
| Password change | The generation is incremented, every session of the account is revoked and a new full one is created, in one transaction (Amendment 1, DR-02) |
| Sign-out | `POST`; the row is revoked, the cookie cleared; the back button shows no data (`no-store`). With an expired session the cookie is cleared and the sign-in page shown. Neither cancels an admitted T2 (Amendment 1, DR-06) |

The browser holds only the opaque token, in a cookie, and the theme choice (section 7).
Nothing is kept in `localStorage`. All expiry is judged by the database clock.

### Credential lifecycle (Amendment 1, DR-02)

**Generation.** `accounts.credential_generation` is incremented by `reset` (which is also the
only way to re-enable an account), `disable` and a password change, each under the account
row lock and in the same transaction that revokes every session of the account. A session
records the generation it was issued for, so re-enabling an account never revives an old one.

**The gateway accepts a session** only if all of these hold, judged by the database clock:
- the session's generation equals the account's;
- the session is not revoked, and past neither its idle nor its absolute expiry;
- it is a `full` session, the account is active and is not in password-change state;
- the reviewer principal exists, is active and belongs to the account's tenant.

**Sign-in.**
1. Read `(account id, password_hash, credential_generation, status)`.
2. Verify the password **outside any lock**.
3. In one short transaction: `SELECT … FOR UPDATE` the account; require that the generation
   and the hash are unchanged, the status is active, the initial password has not expired
   and the throttle is not blocked; insert the session; commit.
4. If anything changed, the sign-in fails with the generic message.
5. A rehash on success is `UPDATE … WHERE id = $1 AND password_hash = $verified_hash`, with
   no generation change.

**Lock order**, everywhere: account row → session rows. A transaction locks at most one
account row. No account or session lock is held across T2 or the dispatch.

**Idle extension** is one conditional statement, by the database clock:
- `SET idle_expires_at = least(now() + idle, absolute_expires_at)`;
- `WHERE` the session is not revoked and not expired (idle or absolute), the account is
  active, the generation matches, and the new value is greater than the old one;
- at most once a minute;
- only on authenticated, user-initiated requests: never on static files, health or
  automatic polling.

**Password-change sessions.** A session created while `must_change_password` is set is of
kind `password_change`. It reaches only the password page, sign-out, the theme and static
files; the gateway refuses it on every route. Changing the password increments the
generation, revokes it and issues a new `full` session.

### Cookie and transport (Amendment 1, DR-01)
`AGENTGUARD_CONSOLE_ORIGIN` is the one exact origin, and it is a loopback `http://` origin
(section 3). The session cookie:
- is named `ag_console`; host-only (no `Domain`); `Path=/`; `HttpOnly`; `SameSite=Strict`;
  no `Secure`, because the local profile is plain HTTP;
- is cleared with the same attributes;
- must be unique: **more than one `ag_console` cookie in a request means no session** (fail
  closed), and the cookie is cleared.

`Host` must equal the configured host and port. Forwarded headers are never trusted.

## 7. Route and role matrix

Console routes. `{lang}` is `es` or `en`. **Tenant** is always derived from the session's
account, never from the URL, a form or a header. There is one role, reviewer. Every `POST`
requires the exact `Origin`, and, with a session, the CSRF token.

The "Auth" column has four categories (Amendment 1, DR-06): **none**; **session**, a live
`full` session; **password-change session**, which reaches only the rows marked "any session",
"none" or "any"; and **any session**, either kind. "Any" means with or without a session.

| Method and path | Purpose | Auth | CSRF | Idempotency of writes | Gateway call | Event produced |
|---|---|---|---|---|---|---|
| `GET /` | Redirect to `/{lang}/` by `Accept-Language` | none | — | — | — | — |
| `GET /{lang}/sign-in` | Form | none | — | — | — | — |
| `POST /{lang}/sign-in` | Sign in | none | Origin | Each success makes a new session | `GET /session`, only for a `full` session: the gateway refuses a password-change one (Amendment 1, DR-02) | `security_events`: `sign_in.succeeded`, `.failed` or `.throttled` |
| `POST /{lang}/sign-out` | Sign out | any session | yes | Repeating is harmless | — | `session.revoked` |
| `GET /{lang}/password` | Form | any session | — | — | — | — |
| `POST /{lang}/password` | Change own password (current one required) | any session | yes | A repeat fails on the old password | — | `password.changed` or, since Amendment 5, `password.refused` |
| `POST /{lang}/session/extend` | "Stay signed in" (Amendment 1, DR-06) | session | yes | Slides the idle expiry by the rule of section 6; repeating is harmless | — | — |
| `POST /{lang}/theme` | Set the theme: `system`, `light` or `dark` (Amendment 1, DR-06) | any | Origin; with a session, also the token | Sets one cookie; repeating is harmless | — | — |
| `GET /{lang}/` | Overview | session | — | — | `GET /overview` | — |
| `GET /{lang}/approvals` | Queue of the pending ones, with the first one beside it (Amendment 5) | session | — | — | `GET /approvals`, `GET /approvals/{id}` | — |
| `GET /{lang}/approvals/{id}` | The same screen with this one: to decide, or its result | session | — | — | `GET /approvals`, `GET /approvals/{id}` | — |
| `GET /{lang}/approvals/{id}/approve`, `…/reject` | Confirmation page, with a confirmation token (section 5; Amendment 1, DR-03); decides nothing | session | — | — | `GET /approvals/{id}` | — |
| `POST /{lang}/approvals/{id}/approve` | Approve | session | yes, and the confirmation token | One-shot transition on the approval; a repeat is 409 and shows the stored state | `POST …/approve` | `audit_events`: `action.approved` (or `.approval_expired`, `.revoked`), then T3 and T4's |
| `POST /{lang}/approvals/{id}/reject` | Reject | session | yes, and the confirmation token | As above | `POST …/reject` | `action.rejected` (or `.approval_expired`) |
| `GET /{lang}/requests` | History | session | — | — | `GET /requests` | — |
| `GET /{lang}/requests/{id}` | Request and timeline | session | — | — | `GET /requests/{id}` | — |
| `GET /{lang}/audit` | Audit status (section 12, "The audit read model"; Amendment 1, DR-04) | session | — | — | `GET /audit/summary` | — |
| `GET /{lang}/policy-lab` | Form | session | — | — | `GET /policy` | — |
| `POST /{lang}/policy-lab` | Compare a draft | session | yes | Writes nothing | `GET /policy` | none |
| `GET /static/{digest}/{name}` | CSS, JavaScript, icons | none | — | — | — | — |
| `GET /healthz`, `GET /readyz` | Liveness; database and gateway reachable | none | — | — | `GET /healthz` | — |

- Anything else is a fixed 404 page. Another tenant's id, an unknown id and a malformed id
  give the same page.
- **No `GET` makes a decision or changes any request, approval, account or policy.** An
  authenticated, user-initiated `GET` may slide the session's idle expiry (DR-02); static
  files, health and polling never do (Amendment 1, DR-06).
- **Theme** (Amendment 1, DR-06). The `POST` sets the cookie `ag_theme` (host-only,
  `SameSite=Strict`, one year, not a secret) and redirects to `next`, which must be a local
  path that matches a `GET` row of this matrix (no scheme, no `//`, no backslash); otherwise
  to `/{lang}/`. The theme is applied by the server as `<html data-theme>` from the cookie,
  else by system CSS (`prefers-color-scheme`). There is no inline script and no
  `localStorage`.
- Agents have no account and no session. An API key sent to the console is ignored.
- Operators use the CLIs. An operator who needs the console uses a reviewer's account
  bound to their own reviewer principal.
- The matrix is kept as data in a test: a route that is not in it, or whose
  authentication differs, fails `make verify`. It is the executable allowlist, and each
  route task adds its rows' tests (Amendment 1, DR-06).

### CSRF and cross-origin rules
Cookies are not isolated by port and `SameSite` ignores ports, so another local service on
`127.0.0.1` counts as "same site". These controls stop cross-site *writes*; they do not stop
such a service from receiving the cookie, which is why it is trusted (section 3; Amendment 1,
DR-01). The controls that matter for writes are:
1. the `Origin` of every `POST` equals the configured origin, port included; a missing or
   `null` origin is refused;
2. a per-session token in every form: `HMAC-SHA256(session token, "ag-console-csrf-v1")`,
   never stored, and useless for finding the session token;
3. the `Host` header equals the configured one (DNS rebinding);
4. `SameSite=Strict`, as an additional layer only.

## 8. Screens and their states

A decision takes three steps: the queue, the decision screen, and a confirmation page that
repeats the amount, the currency, the customer, the order, the action and its consequence
(WCAG 3.3.4, for approve and reject alike). No button is preselected there, and no reason
field is required (Amendment 1, DR-03). After the `POST` the browser is redirected to the
decision screen, which **reads the result from the gateway**. A result is never taken from
the URL, the form or the `POST` answer.

### Before deciding, the reviewer sees
1. **What**: "Refund 60.00 €", the currency code, the order id and total, the customer.
2. **Who asks**: the agent's name, and that an AI agent made the request.
3. **Why it needs a person**: the reason code in plain language, the policy version
   number and the rule id.
4. **The total on this order**: the amount already refunded by earlier requests, the
   earlier requests still in progress, this request, and the sum, with the time it was
   read. A note says that later requests on the order are not counted.
5. **Until when**: the expiry, as a time and as minutes left.
6. "Approving authorizes the refund. It is checked again before it is carried out, and it
   can still fail or expire."

### State matrix
Keyed by the stored pair (approval status, request state).

| Stored pair | Shown as | Buttons |
|---|---|---|
| `PENDING`, `PENDING_APPROVAL`, in time | Waiting for your decision | Approve, Reject |
| the same pair, past the deadline | Expired: nobody decided in time. Nothing was refunded | — |
| `APPROVED`, `SUCCEEDED` | Approved and refunded (who, when) | — |
| `APPROVED`, `FAILED` | **Approved, but the refund was not carried out**, with the reason | — |
| `APPROVED`, `EXPIRED` or `REVOKED` | Approved, not carried out: the authorization ran out / was withdrawn | — |
| `APPROVED`, `AUTHORIZED` or `EXECUTING` | Approved; the result is not confirmed yet. If this stays so, an operator must look at it | Refresh |
| `APPROVED`, `UNKNOWN` | **Result unknown. Do not request it again.** An operator must check it | Refresh |
| `REJECTED`, `REJECTED` | Rejected (who, when). Nothing was refunded | — |
| `EXPIRED`, `EXPIRED` | Expired. Nothing was refunded | — |
| `REVOKED`, `REVOKED` | Withdrawn by an operator or a policy revocation. Nothing was refunded. If it had been approved before, that decision stays shown (Amendment 1, DR-08) | — |
| any other pair | "Inconsistent record. An operator must check it." | — |

"Nothing was refunded" is written only where the state machine guarantees it, never for
`UNKNOWN`, `EXECUTING` or `AUTHORIZED`.

Every list and screen also defines: **empty** ("Nothing is waiting for you", with the time
of the last read), **loading** (with JavaScript the button is disabled and says
"Sending…"; without it, the browser's own indicator), **gateway unavailable** (no stale
data shown), **session ended** (below), and **not found**. Error pages carry the correlation
id as a "Reference".

**Session ended** (Amendment 1, DR-06): "Your session ended. If you were deciding a request,
check its status in History before deciding again; if you cannot see it, its outcome is
unknown: tell your operator." An outcome is never inferred from a `POST` status or a stale
page.

### Races
The gateway's transactions settle every case; the console only reports.

| Race | Settled by | What the reviewer sees |
|---|---|---|
| Two reviewers, approve and reject | T2's request and approval locks: the first commit wins, the other gets 409 `APPROVAL_NOT_PENDING` | "Bob already rejected this at 12:04. Your decision was not recorded" and the stored state |
| Approve against the deadline | T2's clock reading after the locks; T3's cap; T4's `authorized_at` | Expired; or approved and not carried out, if the deadline passed between T2 and T4 |
| Approve against a policy or action revocation | The policy advisory lock and the request lock | Withdrawn; or the final result, if the execution committed first |
| Double click or double submit | The same T2 rule | The second answer is a 409 whose stored decision is the reviewer's own, shown as "You approved this", not as an error |
| The answer to an approve is lost | Nothing to settle: T2 and T4 committed or not | **"We could not confirm the result"**, and a link that reads the stored state. The console never re-sends a decision |
| Sign-out, reset or disabling during an approve | The gateway's session check is the admission point, before T2 (Amendment 1, DR-02) | If admitted, the decision stands and is audited; if not, "session ended" |
| A stale or mixed-up confirmation: expired token, other ids, the opposite verb, another session | The confirmation token, then the gateway's match before T2 (Amendment 1, DR-03) | A fixed page: nothing was sent; open the request again |
| The total on the order changes after the page was read | T4 | Approved, not carried out (`CUMULATIVE_LIMIT_EXCEEDED`, `POLICY_STRICTER_AT_EXECUTION` or the balance) |

The console waits 20 s for a decision. That covers the gateway's 5 s executor timeout and
one 5 s lock timeout. In a worse case the reviewer gets the "could not confirm" page,
which is always safe: a repeated approve cannot produce a second refund (G1, T2). Reads
may be retried once; a `POST` never is.

## 9. Web security rules

**Headers** on every HTML response:

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self';
  img-src 'self'; font-src 'self'; connect-src 'none'; form-action 'self';
  base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'
Referrer-Policy: same-origin
X-Content-Type-Options: nosniff
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Permissions-Policy: camera=(), geolocation=(), microphone=()
Cache-Control: no-store
```

- **`Referrer-Policy: same-origin`, not `no-referrer`.** Under `no-referrer` a browser
  sends `Origin: null` with a form `POST` (Fetch standard, "append a request `Origin`
  header"), which would break the Origin check or tempt someone to accept `null`.
- Static files are addressed by digest and cached as immutable. Everything else is
  `no-store`, including the sign-in page and errors.
- No inline script, style or event handler, and no third-party request. JavaScript only
  disables a pressed button and shows the countdowns. Every task works without it.

**Escaping.** Every string is untrusted, whatever its source. Jinja2 runs with autoescape
always on and `StrictUndefined`. The `safe` filter, `Markup`, `autoescape false` and
unquoted attributes are forbidden, checked by a test over the templates. Translations are
plain text with named placeholders; they contain no HTML.

| Field | Source | Allowed form | Shown as |
|---|---|---|---|
| Agent, reviewer, operator name | Identity tables, audit actor | Pattern-checked | Text |
| Customer name | Seed data | **Any text**, at most 200 characters shown | Text, `dir="auto"` |
| Amount, currency | Stored canonical arguments | Integer, `^[A-Z]{3}$` | Formatted per language, with the currency code |
| Order, request, correlation and policy ids | Database | UUID | Monospace, complete |
| Rule id, reason code | Policy author | Pattern-checked, open set | A translation if known; otherwise a general sentence and the code |
| Draft policy and its errors | The reviewer's own paste | Any text up to the limit | Escaped in a `textarea`; errors as location and fixed code |
| The agent's `reason`, model output | — | — | **Not available, not shown** (context, fact 2) |

If a later version shows agent text, it needs its own decision: retention, length, a label
"written by the AI agent, not verified", and no links.

**Input.** Form bodies are limited to 4 KiB (sign-in, password, decisions) and 200 KiB (the
Policy Lab, because form encoding can triple a 64 KiB document). Only the declared fields,
each exactly once; anything else is a fixed 400. Only `application/x-www-form-urlencoded`.

## 10. Logging

`docs/LOGGING.md` applies to the console unchanged: the same launcher, dict config,
outermost middleware and access line (method, route template, status, duration,
correlation id). The AST guard is extended to `src/agentguard/console/`.

- Never logged: passwords, one-time passwords, session tokens or their hashes, CSRF
  tokens, cookies, the service token, login names as typed, customer names, amounts,
  drafts, raw paths, queries, headers or bodies.
- Sign-in history lives in `security_events`, by account id and fixed code.
- The console gives each browser request a correlation id and sends it to the gateway as
  `X-Correlation-Id`. For decisions it becomes the existing `reviewer_correlation_id`, so
  the page's reference, both services' logs and the audit trail can be joined.

## 11. Languages

- The language is in the path (`/es/…`, `/en/…`), so it needs no cookie, no write and no
  JavaScript, and any page can be opened in either language. The switch is a link to the
  same page. `GET /` picks by `Accept-Language`, else Spanish (decision 8). Spanish copy uses
  `tú`.
- Strings live in one typed catalogue per language, in code. A test requires the same keys
  and placeholders in both, and no literal text in the templates.
- **Reason codes.** Every code in the code's own enums (reviews, execution, grants,
  reconciliation, revocation, system policy codes) and in the demo policy has a
  plain-language sentence in both languages. The test derives the list from the enums, so
  a new code without a translation fails.
- **Amounts** are formatted from integer minor units with a small table of currency
  exponents, never through a float: `1.234,56 €` and `€1,234.56`, always with the code
  beside them. A currency that is not in the table is shown in minor units and says so.
- **Times** are shown in the configured zone with its abbreviation, and carry the UTC value
  in `<time datetime>`.
- `<html lang>` is set. Every UI test, browser or not, is parametrized over both languages.

## 12. Sealing the audit trail

### Why not in the transaction
The vision proposes a per-tenant chain whose head is updated in the same transaction as the
event. It would leave no unsealed window. It is rejected for these reasons:

1. **A new lock in every core transaction.** T1, T2, T3, T4, R, the reconciler and both
   revocations would take the tenant's head row and hold it until commit. The whole
   tenant would be serialized on it, including requests on unrelated orders.
2. **The lock order.** The head would be a new last lock, after the `orders` row in T4. But
   `revoke policy` writes one event per request while it goes on locking further requests,
   so there it would not be last. Today that happens to be safe, because the exclusive
   policy lock keeps out every other transaction on those requests. It would still be a
   new deadlock argument to prove, test and preserve in every later change, in
   transactions that have been audited three times without it.
3. **Availability.** A slow or stuck holder becomes `lock_timeout` errors in T4, and those
   become `UNKNOWN` requests that need an operator. An integrity feature would produce
   uncertain refunds.
4. **It does not stop the writers that matter.** The gateway and executor roles would need
   write access to the head, directly or through a `SECURITY DEFINER` function. Either way
   a compromised service could extend the chain with false events, exactly as it can insert
   them today.

The price of sealing afterwards is a window in which an event is not yet protected. It is
stated below and shown in the console.

### The sealer
`python -m agentguard.cli.seal run [--tenant acme] [--batch N] [--dry-run]`: one
idempotent pass, operator-run like the reconciler, in the `migrate` container, as the new
role `agentguard_sealer`. That role has `SELECT` on `tenants` and `audit_events`, and
`SELECT, INSERT` on `audit_seals` and `audit_verifications` (Amendment 1, DR-04). Nothing else
writes those two tables.

For each tenant, in short `READ COMMITTED` transactions of at most 500 events (Amendment 1,
DR-05):
1. take the sealer's own advisory lock for the tenant (a new namespace; a second sealer
   exits with `LOCKED`), **before any read**. No core transaction ever takes it;
2. read the head: the last `(seq, digest)` of the tenant. Each statement has a fresh
   snapshot, so the head is never a stale repeatable-read one;
3. select the tenant's events **that have no seal**, ordered by `id`;
4. append one seal per event with `seq = head + 1, …` and commit. `event_id` is unique.

Step 3 is the correction to the usual design. Because ids can commit out of order (context,
fact 4), `WHERE id > last` would skip an event for ever. With the anti-join a late event is
sealed by the next pass, with a higher `seq` than a neighbour with a higher `id`. Seals
already written are never reordered.

**What the order means** (Amendment 1, DR-05). It is a conditional statement. Under the
documented writers:
- T1 inserts the request and its first events atomically;
- every later state change holds the request lock;
- ids come from the sequence at insert, with `CACHE 1`, and are never reused;

a later event of the same request cannot commit before its predecessor. Ordering by `id`
among the visible unsealed events therefore preserves each request's causal order, across
batches too. This is a **premise to prove in the sealer task** (TASK-046), with an inventory
of every `audit_events` writer: T1–T4, R, the dispatch's `UNKNOWN`, refusals, the
reconciler, both revocations, the key CLI and the account CLI. If any writer breaks the
premise, the promise is narrowed to the state-changing events of serialized requests. No
global, commit or wall-clock order is promised.

**Effect on the core** (Amendment 1, DR-05). The sealer takes no conflicting core row or
advisory lock in the planned normal path. Its reads still use resources and take relation
locks, and DDL or operational contention remains possible. Progress is made in bounded
batches, and nothing assumes that the sealer is scheduled continuously: a backlog only
grows the unsealed count.

### Data model (migration `0016_audit_seals`)

`audit_seals`: `tenant_id uuid`, `seq bigint` (PK both; `seq ≥ 1`); `event_id bigint` UNIQUE;
`event_digest char(64)`; `prev_digest char(64)`; `digest char(64)`; `encoding smallint`;
`sealed_at timestamptz`. Append-only through the same two triggers as `audit_events`.
There is no foreign key to `audit_events`, on purpose: a seal must outlive a deleted event.

`audit_verifications` (Amendment 1, DR-04), the operator's verification records: `id bigint`
PK; `tenant_id uuid`; `verified_head_seq bigint`; `head_digest char(64)`;
`checkpoint_seq bigint`, `checkpoint_head_digest char(64)` and `public_key_fingerprint`, null
when `result` is `unanchored`; `result text` (`valid`/`invalid`/`unanchored`);
`verifier_version text`; `verified_at`, `recorded_at timestamptz`. Append-only through the
same triggers.

Encoding 1, with SHA-256 and the existing RFC 8785 canonical JSON:

```
event_digest = H("agentguard/audit-event/v1\n"   ‖ JCS{id, tenant_id, occurred_at, actor_type,
                                                       actor_id, event_type, correlation_id, payload})
genesis      = H("agentguard/audit-genesis/v1\n" ‖ JCS{tenant_id})
digest       = H("agentguard/audit-seal/v1\n"    ‖ JCS{tenant_id, seq, event_id, sealed_at,
                                                       prev_digest, event_digest})
```

`prev_digest` is the previous seal's `digest`, or `genesis` for `seq = 1`. Ids and `seq` are
encoded as decimal strings and times as UTC with six decimals. The three prefixes keep the
digests from being confused with each other or with a policy hash.

- A payload without a canonical form (a planted float, for instance) is sealed over its
  `payload::text` under the member `payload_text` and reported (exit 3). One bad event
  must not stop the sealing of the others.
- An event without a tenant is reported and not sealed. No code path writes one.

### Checkpoints
A checkpoint is one signed JSON object:
`{format, tenant_id, tenant_slug, seq, head_digest, created_at, key_id, signature}`, with an
Ed25519 signature over the prefixed canonical form of the other fields.

- **The key never enters a container, the database or the repository.** In the demo it is a
  0600 file in the owner's home, made by an owner script. `cryptography` belongs to a
  separate dependency group used on the host only; no service image contains it.
- `scripts/audit-checkpoint` (owner-run) exports events and seals read-only as
  `agentguard_auditor` (plus `SELECT` on `audit_seals`), runs the offline verifier on the
  export, **refuses to sign unless the chain is valid and extends the last retained
  checkpoint**, then signs and appends to the retained file.
- Each release's checkpoint and the public key are committed under `docs/evidence/`. Once
  pushed, an outside party holds a copy that a later rewrite of the database cannot reach.

### The offline verifier
`python -m agentguard.sealing.verify --export FILE [--checkpoints FILE --public-key FILE]`:
no database, no network. Exit 0: valid and anchored. 3: violations, each with a fixed code
and a `seq` or event id. 2: invalid input. 4: the chain is consistent but **unanchored**
(no trusted checkpoint). It always prints how many events are anchored, sealed after the
last checkpoint, and not sealed. Exit 0 vouches for the anchored prefix only; the encoding,
export and trust-root rules are DR-09 (TASK-046, TASK-047).

### What each piece proves
Rewritten by Amendment 1, DR-05. The **anchored prefix** is the seals up to the `seq` of a
checkpoint that was retained independently. What is detectable is a change to the
**membership, content or order of the seals within that prefix**, compared with the retained
head.

| Situation | Detected? |
|---|---|
| An event in the anchored prefix changed or deleted, or its seal changed, removed, added or moved | **Yes** |
| Seals and events of the anchored prefix rewritten consistently, with the checkpoint retained and the key safe | **Yes**: the head at the checkpoint's `seq` differs |
| The chain cut off below the checkpoint's `seq` | **Yes** |
| An event added outside the anchored prefix | It is reported as unsealed, or as sealed after the checkpoint. That **proves nothing** about when it was inserted, or about misconduct |
| An event with a lower `id` sealed later than one with a higher `id` | Normal: a late commit (context, fact 4) |
| A suffix that no checkpoint covers, rewritten, re-sealed or cut off | **No** |
| An event changed **before it was sealed** | **No** |
| An event deleted that was never sealed | **Not by the seals**. `verify_chain` may notice a gap |
| A full rewrite by someone who holds the data, the key **and** every retained checkpoint | **No** |
| A false but well-formed event inserted by a compromised service, then sealed | **No**. Sealing shows that nothing changed *since* it was anchored, not that it was true |
| A gap in `audit_events.id` | Means nothing: rolled-back transactions leave gaps |

The physical order of rows in SQL, and the order of lines in an export, are not integrity
properties.

**Events from before 0016** are sealed on the first run, in id order. From the first
checkpoint on, the chain vouches that they have not changed *since then*; it says nothing
about the time before.

**Coexistence.** The append-only triggers prevent ordinary writes, `verify_chain` and
`verify_request_evidence` check meaning, and the seals, compared with a retained checkpoint,
show changes in the anchored prefix (Amendment 1, DR-05). All three stay, and none replaces
another.

**Failure modes.**

| Failure | Effect |
|---|---|
| The sealer does not run | The window grows; nothing else is affected. The console and the verifier show it |
| It crashes in a batch | That transaction rolls back; the next pass continues |
| Two sealers | The second stops with `LOCKED` |
| The seal role is stolen | It can append wrong seals, which the verifier reports, and false verification records, which only running the verifier again shows (Amendment 1, DR-04). It cannot change events or hide a change |
| The key is lost | Make a new one; old checkpoints stay verifiable with the old public key |
| The key is stolen | The thief can sign false checkpoints; the retained ones still contradict a rewrite |

### The audit read model (Amendment 1, DR-04)
**The operator records a verification.** After running the offline verifier, the owner runs
`python -m agentguard.cli.seal record-verification` in the `migrate` container, as
`agentguard_sealer`. It reads the verifier's JSON report from standard input (compose has no
bind mounts), validates it strictly and appends one row to `audit_verifications`. The row is
the operator's statement, not a proof: the CLI does not repeat the verification, and whoever
can write as the owner can write a false row.

**The gateway reads it.** `GET /internal/v1/console/audit/summary` returns, for the session's
tenant, counts and numbers only:

```json
{
  "sealed_events": 1284, "unsealed_events": 7, "head_seq": 1284, "last_sealed_at": "…",
  "verification": {"result": "valid", "verified_head_seq": 1284, "checkpoint_seq": 1251,
                   "public_key_fingerprint": "…", "verifier_version": "…",
                   "verified_at": "…", "recorded_at": "…"}
}
```

`verification` is the tenant's latest record, or `null`. The numbers cover the whole tenant,
tools outside the reviewer's permission included: that metadata is authorized here for every
signed-in reviewer of the tenant, and nothing else about those events is returned. The
request timeline stays scoped.

**The Audit page** distinguishes, in words:

| State | Shown as |
|---|---|
| A seal exists | "Sealed in the database (seal no. N)" |
| No seal | "Not sealed yet", with the count |
| Latest record `valid` | "Verified by the operator up to seal no. N at hh:mm against checkpoint no. C, key fingerprint F", with its source (the operator's verification record). If N is above C, the seals after C are stated as not anchored |
| Latest record `unanchored` | "The operator checked the chain without a trusted checkpoint": not presented as verified |
| No record | "No verification recorded" |
| A record older than the configured age X | The record, and "verification older than X" |
| Latest record `invalid` | "Verification failed" (danger). An earlier valid record does not hide it |

It **never shows "intact" or green** because a seal exists or because a record was returned.
The page states that it reads the same database it describes, and that the independent proof
is the offline verifier with the retained checkpoint.

**The request timeline** shows "Sealed, no. 42" or "Not sealed yet" beside each event, as
information.

## 13. The Policy Lab

A signed-in reviewer pastes a draft policy document or picks a bundled example. The console
validates it with `parse_strict_json` and `parse_policy`, and runs the pure
`agentguard.domain.evaluator.evaluate` on a fixed set of synthetic cases, once with the draft
and once with the published version read from the gateway.

- The result is a table: the case in plain language, the current decision and the draft's,
  each with its reason code, with the differences marked by text and not only by colour.
- The published version's number and sha256 are shown, so the comparison is identified.
- **Cases** are hand-written data in the repository (at most 50): both sides of each demo
  threshold (50.00 and 200.00), cumulative amounts, another currency, an out-of-scope
  order, the read tool, an unusable cumulative fact, and one non-monotone example (T26).
  Their facts are part of the case; nothing is looked up.
- **Limits:** 64 KiB per draft; the model's own 100 rules and 20 conditions per rule.
- **It cannot have an effect.** It runs in the console process, which has no grant on core
  tables. The draft is not sent to the gateway, stored or logged. A test runs the Lab and
  compares the **contents and digests** of the relevant core tables before and after; row
  counts alone would miss an update (Amendment 1, DR-11).
- **It is not publishing.** Publishing stays with the operator's lifecycle. The page says:
  "This is a simulation with invented cases. It changes nothing."

**The vision differs:** it allows "appropriately authorized historical snapshots". Deferred
to v0.3. An honest replay needs the facts T1 decided on (scope, tenant match, order state)
recorded with each request. Only the cumulative amount is stored today, and reading
today's facts instead would give wrong answers that look right. It also needs a decision on
who may read other people's past requests in bulk, and for how long.

Failure modes: an invalid draft shows location and code for each error; if the gateway is
unavailable the draft is evaluated alone and the page says that there is no comparison.

## 14. Accessibility and layout

**Target** WCAG 2.2 AA. It is a target with tests, not a certification.

- Works with a keyboard alone, in reading order, with a visible focus; after an error the
  focus moves to the message. Headings, labels, landmarks and a skip link.
- State is always given in words; colour only supports it. Contrast is checked on the
  real components in the chosen design, not only on the tokens.
- Targets are at least 24 × 24 CSS pixels (2.5.8); the decision buttons at least 44 high.
- Approve and reject differ in wording, position and shape, and neither is preselected.
- One column from 320 CSS pixels up, without horizontal scrolling; tables become lists.
- Sign-in allows paste and password managers (3.3.8). The approval deadline and the 8-hour
  session limit cannot be extended. We treat both as security limits under the
  "essential" exception of 2.2.1; that is our reading, not an assessor's.

## 15. Test plan

| Layer | Where | What |
|---|---|---|
| Unit | `make verify` | Route matrix, headers, escaping over the templates, catalogue parity, formatting, throttling, sessions, state matrix (every pair), sealing vectors, offline verifier, Policy Lab golden cases, AST and packaging guards |
| Integration (PostgreSQL) | owner run and CI | Grants of every new role, gateway derivation of the reviewer, cross-tenant ids and counts, the races of section 8 with pause points, the `channel` shape, sealing under concurrency and rollback, tampering as the owner |
| Browser | owner run and CI | Playwright in a pinned container |

**Browser tests** run in a container that shares the **console container's** network
namespace (`network_mode: "service:console"`, not host networking), so the browser uses the
configured loopback origin. `scripts/console-browser --docker "sudo docker"` starts a fresh
synthetic stack, runs the tests and removes it. CI runs the same script as a new job;
making it a required check is an owner step.

**Implemented in TASK-040 for the shell** (the sign-in page, the theme, the languages, the
error pages): `scripts/console-browser`, `tests/browser/`, the results in
`browser-out/summary.json` and `browser-out/host-check.json`
([`BROWSER_TESTS.md`](../BROWSER_TESTS.md)). The second-port test uses a synthetic cookie until
TASK-042. Chromium runs there with `--no-sandbox`, in that test container only: a residual the
Tech Lead accepted on 2026-12-13, with its reasons in `BROWSER_TESTS.md`. The rest of the list
below comes with the screens it needs.

Covered in a real browser, in both languages, at desktop and phone width: sign-in,
forced password change, fixation, sign-out and the back button, idle and absolute expiry;
CSRF from another port and with a `null` origin; a second local port that records whether it
receives the session cookie (Amendment 1, DR-01); markup in a customer name; framing; a CSP
violation listener that must stay silent; another tenant's ids; every row of the state
matrix; the races; double submit; a lost answer; the whole approve path by keyboard and
with JavaScript off; automated accessibility checks.

Screenshots of each state, in both languages, are CI artifacts, and a chosen set is
committed as evidence per release. They show synthetic data only.

**The order differs from the brief:** the browser harness comes second, not eighth. CSP,
cookies and framing are enforced by browsers, so each later task needs it to show what it
claims, and checkpoint 2 needs its evidence.

## 16. The 60-second demo

Tenant `acme`, seeded synthetic data, a fresh stack, real recorded results and no mock-ups.

| Time | Screen | What happens |
|---|---|---|
| 0–10 s | Terminal, then the queue | The agent asks for 40.00 € on order-4 (done automatically) and 60.00 € on order-2 (held). The queue shows one request |
| 10–35 s | Decision, confirmation (Spanish, phone width) | Alice reads amount, customer, the policy's reason code in plain language, the total on the order and the deadline, and approves. The screen shows "Approved and refunded" |
| 35–45 s | History | 300.00 € on order-4 was denied by the policy; a repeated request with the same key is one entry, not two |
| 45–60 s | Timeline (English), then the terminal | Asked, held, approved by Alice, carried out; the sealed numbers; the offline verifier exits 0 |

A second, separate walkthrough shows the uncomfortable cases: expired, decided by someone
else, approved but not carried out, and result unknown.

## 17. What v0.2 does not claim

- Not production-ready, not certified, not for real money or real personal data.
- Not safe against a compromised console: it can act as reviewers who have accounts and
  can mislead them. It is bounded, not prevented (P2).
- Not safe from other programs that listen on the console's host name: on any port, they are
  trusted in the local profile (section 3; Amendment 1, DR-01).
- Not "immutable" audit. Changes are detected up to the last retained checkpoint, with the
  exceptions of section 12. Nothing is prevented, and no event is proven true. The Audit page
  repeats the operator's record; it is not an independent proof (Amendment 1, DR-04).
- Not multi-factor, not single sign-on; no self-service recovery.
- No protection against a reviewer who decides badly, or against stolen credentials used
  within the reviewer's permissions.
- The Policy Lab predicts nothing about real traffic.
- WCAG 2.2 AA is a target. Docker, the host, PostgreSQL and the operator are still trusted.
- G1–G8 are unchanged: the console adds no guarantee to the core and removes none.

## 18. Questions answered at checkpoint 1

None is open. The Product Owner's five questions are answered by decisions 7 to 11 (section
1). The external reviewer answered the five below in the
[result](../audits/2026-12-13_v0.2_design_review_result.md), §2: agreed, with conditions that
are Amendment 1 and the acceptance criteria in `docs/ROADMAP.md`.

1. Is the session-bound derivation (A+) sufficient, and is it acceptable that the console
   routes share the gateway process, whose port the agent can reach (P2)?
2. Is the additional `channel` key, in a new shape beside `_T2`, acceptable as the only
   change next to a core transaction?
3. Is the anti-join sealing order sound, in particular the claim that the events of one
   request are always sealed in their true order?
4. Is a key on the same host as the database, with checkpoints published in the
   repository, an honest anchor for a synthetic demo?
5. Are the session, throttling and password parameters adequate? Should `security_events`
   be sealed as well? (Planned: no. It is append-only and outside the core trail.)

## 19. Consequences

- New code to maintain: a web application, accounts, a sealer and a browser test suite.
  The core changes by read routes, one authentication path and one audit shape.
- Two new network paths to PostgreSQL and the gateway, each with its own credential. The
  isolation probe gains checks that the agent reaches neither the console nor, with any
  credential it has, the console routes.
- Four more secrets to provision: the console token, the console login's password, the
  reviewers' passwords and the checkpoint key.
- If time runs short, the Policy Lab goes first, then the checkpoint automation. The
  security gates `V2-I2` and `V2-I3` are not negotiable.

## Amendment 1 (TASK-038, checkpoint 1)

2026-12-13. Checkpoint 1 was held on `51c8fe7`
([request](../audits/2026-12-13_v0.2_design_review_request.md),
[result](../audits/2026-12-13_v0.2_design_review_result.md)): **APTO CON CORRECCIONES**. The
Product Owner accepted the result and authorized continuing Phase 5 once this amendment is
committed. The sections above already contain the amended contract; this section records
what changed, why, and the planned tests. Nothing here is implemented.

The result refers to the task numbering before this amendment (TASK-038…051); add one to
each number it cites.

### DR-01 — The local trust boundary
*Sections 3, 6 (cookie and transport), 7 (CSRF), 17; T29, T30, T35.*

The earlier text offered an `https://` deployment and treated another local port only as a
CSRF source. The same fact, that cookies ignore ports, also discloses the cookie. Now: the
loopback origin only, an exact cookie contract with duplicates refused, and every listener on
the console's host name stated as trusted.

**Planned tests:** every non-loopback or `https://` origin refused at start; the published
bind; cookie attributes when set and cleared; two `ag_console` cookies; a wrong `Host`;
forwarded headers ignored. In the browser, **a second port on the same host** that
distinguishes two things: the form it posts is rejected (CSRF), and whether it received the
cookie (disclosure). If the cookie is sent, the test records that exact residual and asserts
nothing more. The cookie must not be sent to a different host. No real session secret is
kept in an artifact.

### DR-02 — The credential lifecycle
*Sections 2 (admission), 4 (grants, tables), 6; T28, T29.*

A sign-in that had verified an old password could insert a session after a reset, and a late
renewal could revive an expired session. Now a generation number, one lock order and
conditional updates decide those races, and the gateway's check is the admission point.

**Planned race tests** (TASK-042, with pause points): old password verified → reset → session
insert; reset against password change, and against rehash; sign-in against disable;
concurrent refresh against sign-out, and against expiry; force-change bypass; disabled
reviewer; tool permission removed.

### DR-03 — Confirm exactly what was seen
*Sections 5 (review binding), 7, 8; T37.*

The fingerprint alone did not catch a swap between two requests with identical arguments, or
between the two verbs.

**Planned tests:** two requests with identical arguments; swapped ids; the opposite verb; a
stale page; an expired token; another session's token.

### DR-04 — The audit read model
*Sections 4, 5, 7, 12 (data model, the audit read model), 17; the design's Audit screen.*

The design's Audit screen claimed a verified chain, but no route, grant or trusted source
could support it. Now the page shows seal counts and the operator's own verification record,
each with its source.

**Planned negative tests:** an absent, a stale, an unanchored and a failed record; another
tenant's record; an unsealed suffix; no event payload in the summary.

### DR-05 — Sealing order and what it proves
*Section 12 (the sealer, what each piece proves, coexistence); T38.*

The order claim was unconditional and the detection table claimed too much. Now the claim is
conditional on a writer inventory, and the table speaks only of the anchored prefix.

**Planned tests** (TASK-046): inverted id visibility across two requests; several events in
one transaction; rollbacks; several batches; every writer family, refusals included;
concurrent sealers.

### DR-06 — The route and state matrix becomes executable
*Sections 6 (sessions), 7, 8; the design reconciliation.*

Added: the theme, session-extension and audit rows, the password-change session category and
the safe `next`. Replaced: "no `GET` changes anything" and "nothing was sent".

**Planned tests:** every row for route, method, authentication, CSRF, absence of business
effects and headers, error paths included; each theme value and an unknown one; hostile
`next` values (a scheme, `//`, a backslash, a path outside the matrix).

### DR-07 to DR-14
They do not block coding. They are acceptance criteria per task in `docs/ROADMAP.md`,
"Checkpoint 1 conditions by task". Where the text above contradicted one of them, it was
corrected and marked: the queue order and the revoked state (DR-08), exit 0 (DR-09), the Policy
Lab's no-effect test (DR-11) and the actors of the `channel` events (DR-12). The design's
changes (DR-13) are in [`AMENDMENTS.md`](../design/v0.2/AMENDMENTS.md).

## Amendment 2 (TASK-039)

Decided by the Tech Lead on 2026-12-13, in the TASK-039 brief.

- **History has the outcome (state) filter and the cursor, nothing else.** The prototype's
  search box and day filter are not in v0.2. A customer name typed into a search would end up
  in a URL, and so in the browser history, which breaks T36; and the cursor already orders the
  list by time. §5 and §7 do not change: they never had either.
- **`GET /` without a session goes to `/{lang}/sign-in`.** The `/{lang}/` of §7 is the target
  once a session exists (TASK-042).

## Amendment 3 (TASK-041)

From the TASK-041 brief (Tech Lead, 2026-12-13) and its implementation.

- **A third role, `agentguard_console_purge`** (DR-07), created by 0015 next to the two of §4.
  Complete list: `USAGE` on schema `console`; `SELECT` and `DELETE` on `sessions` and on
  `sign_in_throttle`. Deliberately absent: everything else, so `accounts`, `security_events`
  and every table in `public`, `audit_events` included. Only
  `python -m agentguard.cli.accounts purge [--dry-run]` uses it.
- **Retention.** The purge deletes sessions revoked or expired more than 7 days ago, and
  throttle rows without a current block, not updated for 24 hours and below 100 consecutive
  failures. A hard-stopped row is never purged: only `reset` clears it.
- **§4, "`DELETE` of expired rows"** for `agentguard_console_admin`: a grant cannot name rows,
  so the privilege covers every session row. No admin command uses it; the purge has its own
  role.
- **A network `console-db`** (internal): `db`, the console and `console-admin`. The console
  still never joins `backend`, and has no route to the executor.
- **§6, the order of the password rules:** Unicode NFC and no other change; 15 to 128
  characters; at most 512 bytes of UTF-8 before hashing; the list of common passwords, the
  login name and a single repeated character. The list was written for this project. It is
  **not** a claim of NIST SP 800-63B compliance.
- **§6, the queue for hashing:** 2 hashes run and at most 8 wait, for 5 seconds at most;
  anything beyond is refused at once. The limits are per process, and the console runs one.

## Amendment 4 (TASK-042)

From the TASK-042 brief (Tech Lead, 2026-12-13) and its implementation. The first two points
were put to the Product Owner, who chose them.

**The rule, and who applies it (§5, §6)**
- **One rule, two readers.** `agentguard.domain.sessions.session_refusal` judges a session, with
  the database's clock. The console and the gateway both call it; each reads the rows itself.
- **The console cannot read the reviewer's status**: its role has nothing in `public`. It passes
  "judged by the gateway". Every page for a `full` session asks the gateway, whose 401
  `SESSION_INVALID` ends the session there too. A `password_change` session never reaches the
  gateway, so a disabled reviewer could still choose a password; the next page refuses them.
- **The account's throttle key stays a digest of the login name** (TASK-041), not of the account
  id as the brief says. `reset` finds the row by it, and a login name never changes.
- **`GET /session` is called by the home page, not by the sign-in `POST`** (§7). The sign-in
  ends in a redirect, and the page that follows asks.

**Throttling (§6, DR-07)**
- **Unknown login names share 4096 buckets**: an HMAC of the name under the console token,
  modulo 4096. Storage is bounded, and two unknown names may share a wait.
- **Counters that only an unverified failure raises stop at 99**: those of unknown names and of
  sources. 100 is the hard stop, and the purge never deletes a row with 100 or more. Only a
  password that was checked against an existing account's hash can bring the count to 100.
- **The waits** are 1, 2, 4, 8 and then 15 minutes, for an account from the 5th consecutive
  failure and for a source from the 30th. A source's counter starts again after 15 minutes
  without a failure. The source is counted before the account, in one transaction.
- **An attempt during a wait is recorded and not counted.** One refused for lack of a place in
  the hashing queue (`BUSY`, 503) is neither.
- **A form that cannot be a sign-in** (a login name or a password outside the rules) costs the
  same work, counts for the source only and looks up no account. So does a sign-in whose
  credentials changed between the check and the lock: its password had been right.

**Answers (§7)**
- A failed sign-in is the sign-in page with 403, a wait 429, a refused new password 422; the
  fixed 503 covers a full queue, the database and the gateway. The five cases of DR-07 and a
  malformed form get the same bytes. A wait is a different page, the same for a name with and
  without an account.
- The visible texts are the approved ones of `docs/design/v0.2/`, which differ in wording from
  §6. The role reads "Persona revisora" / "Reviewer", without assuming a gender.
- A request whose cookie is a token without a usable session goes to the sign-in page with the
  fixed `?ended=1`, and the cookie is cleared. A malformed or duplicated cookie is cleared
  without the flag. The reason is in the log only.
- `GET /` looks at the cookie's form and nothing else; the page it leads to checks the session.
- The navigation is hidden until its pages exist (TASK-043). Language and theme are in the
  account panel where there is one, and at the top of the page elsewhere.

**The idle extension (§6)**
- It runs on each `GET` (not `HEAD`) of a session's pages and on their `POST`s once the form
  token is right; never on sign-out, the theme, static files or health.
- "At most once a minute" means that the expiry would move by 60 seconds or more. So an idle
  time of 60 seconds, the shortest allowed, is never extended.
- **The session's row is locked first, in its own statement.** One conditional `UPDATE` alone
  could revive a session: if it waited for a lock that was let go without a change, PostgreSQL
  would not judge the row again, and the expiry might have passed meanwhile.

**The form token (§7)**
- It is checked before the fields, and its absence is a 403.
- The theme's `POST` needs it whenever the request has a well-formed session cookie, live or
  not. The token comes from the cookie alone, so that route reads no session.

**Events.** A session replaced by a new sign-in in the same browser is revoked as `ROTATED` on
its row; it has no event of its own beside `sign_in.succeeded`.

**Settings.** `AGENTGUARD_CONSOLE_SESSION_IDLE_SECONDS` (60 to 1800) and `_ABSOLUTE_SECONDS` (300
to 28800) can only shorten a session, for tests. `AGENTGUARD_ENV=prod` refuses anything but the
defaults.

**Pause points.** `ConsoleStore._pause` does nothing. The race tests replace it in a subclass in
`tests/integration/`, which the image does not contain and which needs the repository's two
test settings.

## Amendment 5 (TASK-043)

From the TASK-043 brief (Tech Lead, 2026-12-13) and its implementation. It records how the read
part of §5, §7 and §8 was read. No transaction that decides or executes changed.

**The gateway's read routes (§5, DR-08)**
- **One snapshot for each route**, not only for the detail: `/overview`, `/approvals` and
  `/approvals/{id}` are each one `REPEATABLE READ, READ ONLY` transaction, rolled back at the
  end. `observed_at` is its `now()`, and the console measures "minutes left" from it.
- **`/approvals` has one status, `pending`**, which is also the default. An approval past its
  deadline is not in it, whatever its row says, and can still be read by its id. Decided
  requests are History (TASK-045). `limit` is 1 to 50, 20 if it is left out.
- **The cursor** carries the last `(expires_at, id)`. It is signed with a key derived from the
  console's service token, in a domain of its own, over the tenant and the status. A forged one
  and another tenant's are the same 400 `INVALID_CURSOR`.
- **`decided_last_24h`** counts the approvals that a reviewer decided in the last 24 hours, by
  the state of their request now.
- **`needs_operator`** counts `UNKNOWN`, and `EXECUTING` and `AUTHORIZED` under the conditions
  on which the reconciler would take them, its grace included. It counts requests, also those
  that the policy allowed by itself and that never had an approval.
- **Missing facts.** A fact that is absent is `null`, and `missing` has its reason code under the
  field's name. `cumulative.now` is `null` (`REQUEST_FINISHED`) once the request holds no
  reservation: a paid refund is already in the refunded part, and adding the own amount would
  count it twice. `decided.channel` is `null` (`NOT_RECORDED`) until TASK-044 records it.
- **Fields beside those of §5:** `customer.in_agent_scope` (whether the customer is assigned to
  the agent now), `scale`, `approval_window_seconds` (this gateway's configuration) and
  `events`.
- **`scale`** is the two limits, worked out in the gateway. It is there only if the published
  policy is the version that decided the request, its refund rules are exactly the three bands
  of the demo policy, in one currency, and the request fell in the middle one. The policy
  document never goes to the console.
- **`events`** is the request's audit trail: event names, times and reason codes, the latest 100.
  Never a payload or an actor. A name that the catalogue lacks is `unknown`.
- **`T4_CUMULATIVE_BEFORE` is untouched.** The two parts have a statement of their own,
  `T4_CUMULATIVE_PARTS`, with the same terms. One test compares the text of the terms, and
  another the numbers on PostgreSQL.

**The pages (§8)**
- **One screen at two addresses.** `/{lang}/approvals` has the list and its first request,
  `/{lang}/approvals/{id}` the list and that request. Both take the inbox's cursor, and the rows
  and the language links keep it; the `next` of a form never has a query. A request that is not
  on that page of the queue, as every decided one, is shown with no row marked. The list and
  the request are two reads of the gateway, each with its time; without either one the page is
  the fixed 503.
- **The navigation has one link, Inbox.** History comes with TASK-045, Audit with TASK-047 and
  Policies with TASK-048. Until then "Nothing is waiting for your decision" does not point to
  History, as the approved sentence does.
- **Approve and reject are two disabled buttons** with one note, outside any form. The page
  carries `request_id` and `args_fingerprint` on its `<article>`, for TASK-044.
- **An order is named by the first 8 characters of its id.** The schema has no other number for
  it. The whole id is in the technical details.
- **"No money moved"** is said for five situations: past the deadline, expired, rejected,
  revoked, and revoked after an approval. `APPROVED` with `FAILED`, `EXPIRED` or `REVOKED` says
  "not carried out", as in the matrix.
- **Urgent** means that 5 minutes or fewer are shown, and it is said in words too.
- **Times** have the zone's abbreviation. An amount has its currency code beside it unless the
  figure already shows it. An unknown currency is shown in minor units and says so.
- **The inbox's lead leaves out "50 €"**: no amount of a policy is written in the copy.

**The password page (§6, §7; carried over from TASK-042)**
- **A wrong current password counts for the account**, in the same counter as the sign-in and
  with its hard stop at 100; never for the source. During a wait the answer is 429 with the
  sign-in's general message, after the same work as any other.
- The wait is judged again under the account's lock: a right password that was checked before
  the wait began changes nothing. A change that succeeds clears the counter.
- A refusal is the security event `password.refused`, with a fixed reason code.
- **Residual:** someone with a stolen live session can now disable the password of its account,
  as anybody who knows a login name already could (T28).

## Amendment 6 (TASK-044)

From the TASK-044 brief (Tech Lead, 2026-12-13) and its implementation. It records how §5
"Review binding", §8 and DR-03, DR-08 and DR-12 were read for approve and reject. T1, T3, T4,
R, the reconciler, revocation and their lock order did not change; T2 changed only by the
`channel` value below. Amendment 5's "two disabled buttons" is superseded.

**The gateway's decision routes (§5, DR-03)**
- `POST /internal/v1/console/approvals/{id}/approve` and `…/reject`, on the console `router`
  (service token and `X-Console-Session`, a full session). The order: the session (401); the
  body, at most 1 KiB, parsed strictly (`parse_strict_json`: an object with exactly
  `request_id`, a hyphenated UUID string as the read routes accept it, and `args_fingerprint`,
  64 lower-case hex digits; anything else 400 `INVALID_REQUEST`, echoing nothing) and the path id, both before any read of the database; a query is 400; then
  the approval in the session's scope, by tenant **and** permitted tools (the identical 404 of
  the read routes); then the comparison (409 `REVIEW_MISMATCH`); then the existing T2 and
  dispatch through `review_answer`, the same function that answers the API-key route.
- **The comparison is a read of its own** (`ConsoleReadStore.binding`: one `REPEATABLE READ,
  READ ONLY` transaction, scoped as above), before T2 and outside it: the request id by equality,
  the fingerprint with `hmac.compare_digest`. A mismatch writes no event and no row and
  dispatches nothing; the gateway logs the fixed line `console decision refused:
  REVIEW_MISMATCH`, never a value. Between this read and T2 the stored request id and
  fingerprint cannot change (they are immutable), so the read adds no race; whether the
  approval still waits is T2's question, as for the API-key route.
- The `X-Correlation-Id` of the console's call is T2's `reviewer_correlation_id`.

**The `channel` key (DR-12)**
- T2 (`review_approval`, and through it `_apply`) takes `channel: Channel | None = None`; the console route passes
  `Channel.CONSOLE`. When it is not `None`, the payload of `action.approved`, `action.rejected`,
  `action.approval_expired` and `action.revoked` that T2 writes gets `"channel": "console"`.
  Nothing else in T2 reads it. The API-key route passes nothing, so its payloads are
  byte-identical to before.
- The catalogue gives those four events a second shape (`CONSOLE_SHAPE`) that only the actor
  T2 writes each of them as may use (`CONSOLE_SHAPE_ACTORS`: the reviewer for an approval or a
  rejection, the service `gateway` for an expiry or a revocation found by the attempt, where it
  records the channel of the attempt, not an approval); the chain verifier reports any other
  actor as `CHANNEL_ACTOR_NOT_ALLOWED`, and `channel` has the value shape `console`, nothing
  else. The reconciler, T3, T4 and the revoke CLI never write it.
- **Consumers.** The SQL oracle has a ninth check, O9 (`channel` only on those four events, as
  those actors, with a `reviewer_id`, only `console`); `agentguard.demo.oracle`, `scripts/demo-oracle` and
  `scripts/demo-agent-run` count nine. `GET /approvals/{id}` reads `decided.channel` from the
  decision's event: `"console"`, or `null` with `missing["decided.channel"] = NOT_RECORDED`
  (an API-key decision, or one older than this task). `decided.is_me` says whether the session's
  reviewer decided it. The committed evidence files hold no audit event (pinned by a test).

**The confirmation token (§5, DR-03)**
- `HMAC-SHA256(key, "ag-console-confirm-v1\n" ‖ JCS{account_id, approval_id, request_id,
  args_fingerprint, action, issued_at})`, written as 64 lower-case hex digits. The key is the
  session token's ASCII bytes, as for the form token, whose message (`ag-console-csrf-v1`) is
  different, so the two never sign the same bytes. Every member is a string: the ids as a
  canonical UUID (lower case, hyphenated), the fingerprint as the gateway gave it, `action`
  `approve` or `reject`, `issued_at` the database's `now()` of the console's read of the
  session, in UTC with microseconds and `Z` (`2026-12-20T09:04:00.123456Z`).
- **Fresh** means `issued_at` at most 600 s before the database's `now()` of the `POST`'s own
  session read, and at most 5 s after it (one database clock, so the bound only absorbs
  rounding). The approval's deadline is not judged by the console: T2 judges it.
- The form carries exactly `confirmation`, `issued_at`, `request_id`, `args_fingerprint`,
  `action` and `csrf_token`, each once; the token is never in a URL.

**The console's checks and answers (§5, §8)**
- `GET /{lang}/approvals/{id}/approve|reject` reads the session and the approval from the
  gateway. Only an approval that is `PENDING` with its request `PENDING_APPROVAL`, before its
  deadline by the gateway's `observed_at`, gets the form; anything else is a 303 to the decision
  screen, which says what it is. A query is 400. The page repeats action, amount, currency,
  customer, order and deadline, says the consequence, and has one submit button with the verb
  and the amount, and a back link: nothing preselected, no `autofocus` on the button, no
  shortcut, no reason field.
- `POST` (route matrix `Csrf.CONFIRMATION`): the middleware's `Origin` and `Host` and the full
  session come first, with their usual answers (403, 303 to sign-in). Then, in order: no query;
  the form (`forms.read_post_form`: form type, at most 4 KiB, exactly those fields once, the
  form token); the verb is the route's; the token verifies for the path's approval and this
  session's account; it is fresh. **Any of these failing is one page, 400 "Nothing was sent.
  Open the request again."**, with its reference: which check failed is not said.
- Then one call to the gateway, timeout 20 s, **never repeated**. Its answer is mapped and the
  result is read back, never assumed: 2xx → 303 to the decision screen (the stored state, read
  again); 409 `APPROVAL_NOT_PENDING`, `APPROVAL_EXPIRED` or `POLICY_REVOKED` → the decision
  screen itself with status 409 and a note from the stored state (focused): the reviewer's own
  same decision ("You approved this at …", a double submit, neutral), their own opposite one,
  someone else's (with name and time), or "Decision not recorded" with the matrix's words when it
  expired or was withdrawn first; 409 `REVIEW_MISMATCH` → the fixed 409 page "Nothing changed";
  401 → the session-ended page (which never says whether a decision was sent, DR-06); 404 → 404;
  a timeout, a lost or unreadable answer or a 5xx → the fixed 502 page "We could not confirm the
  result" (it may or may not be recorded; do not send it again; a link to the stored state).
  Nothing new is logged by the console.
- **`UNKNOWN`** on the decision screen adds that the result is unknown, not to request it again,
  and that revoking the policy does not cancel it. It is never "withdrawn" or "nothing refunded".

**The script (§9)**
- One file, `static/js/console.js`, served from the console's own static path under the
  unchanged CSP (`script-src 'self'`, `connect-src 'none'`, Trusted Types). It writes no markup
  (`textContent` only), makes no request and stores nothing. It does two things: on submit, a
  decision form's button is disabled and reads "Sending…" (a second submit of the same page
  does nothing; a page restored from the back-forward cache is enabled again, and the gateway
  answers a second decision with a 409); and it unhides the session notice, whose form is the
  existing "stay signed in" `POST`, at a time the server wrote. Every page works without it.
- **The notice's lead** is `min(120 s, idle / 4)` before the idle end: a shortened idle time
  (the browser stack's 60 s) would otherwise show it at once.

**Times (§8; carried over from TASK-043)**
- A time is said relative to the gateway's `observed_at` in the configured zone: today "at
  00:12", tomorrow "tomorrow at 00:12", any other day with its date, always with the zone's
  abbreviation, in `<time datetime>` in UTC. Used in the hero, the inbox, the confirmation page
  and the decided-at lines.

**Tests and gaps.** Unit: `tests/unit/console/test_console_confirmation.py`,
`test_console_decisions.py`, `test_console_gateway_client.py`, `test_console_formatting.py`,
`tests/unit/test_gateway_console_decisions.py`, `tests/unit/test_audit_channel.py`. PostgreSQL
(owner-run): `tests/integration/test_console_decisions.py`, with the races at pause points.
Browser (owner-run): `tests/browser/test_decisions.py`. The browser suite does not show "decided
by someone else", "expired meanwhile" or "could not confirm": they need a second reviewer, a
15-minute wait or a dropped answer, and are covered by the unit page tests and on PostgreSQL.

## Sources
Read on 2026-12-13: NIST SP 800-63B-4 (§3.1.1.2 passwords, §3.2.2 rate limiting); RFC 9106
§4; the WHATWG Fetch standard ("append a request `Origin` header"); argon2-cffi's API page;
MDN `Set-Cookie`; WCAG 2.2 (2.2.1, 2.5.8, 3.3.4, 3.3.8). Not verified, and to be checked in
the implementing tasks: the licences and current versions of the new dependencies. The
behaviour of `Secure` cookies on loopback no longer matters (Amendment 1, DR-01).
