# ADR-004: v0.2 — the reviewer console, audit sealing and the Policy Lab

Status: **Proposed** · Date: 2026-12-13 · Proposed by: the Tech Lead's brief (TASK-037) and
the implementer's analysis · Base: `c4d301a` (`v0.1.1`) · Becomes **Accepted** after the
external design review (checkpoint 1 in `docs/ROADMAP.md`, "Phase 5 — v0.2"). **No code
is written before that.**

Inputs: the external reviewer's vision
([`2026-12-12_v0.2_product_vision.md`](../audits/2026-12-12_v0.2_product_vision.md), an
input and not a decision), the post-release review
([`2026-12-12_v0.1.0_post_release_review_result.md`](../audits/2026-12-12_v0.1.0_post_release_review_result.md),
§3: the UI is a new trust boundary and inherits no approval from the core), the Product
Owner's decisions of 2026-12-12/13, ADR-001, ADR-002 and ADR-003.

Everything below is **planned**. Names of tables, routes, roles and modules are the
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
   choice. This ADR fixes structure, states and contracts, not colours.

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
   and v0.2 sends no notification. See the open question in section 18.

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
(`Authorization: Bearer <AGENTGUARD_CONSOLE_TOKEN>`, at least 32 characters, compared in
constant time, like the executor's) and the session token (`X-Console-Session`). The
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

**Where the check runs.** In the authentication dependency, before T2, exactly like an API
key today. A sign-out or a disabled account that commits after the check does not cancel a
T2 already running (the semantics of T19 for keys). T2 itself re-checks, under its locks,
that the reviewer is active and permitted for the tool.

**Alternative left for the external reviewer.** The console routes live in the gateway
process, whose port is also reachable from `agent-net`. An agent can therefore *send* to
them and gets 401 (256-bit token). A separate `review-gateway` process on its own network
would remove that reachability, at the price of a second process with the same database
role and executor token. Not chosen: it moves the powers instead of reducing them.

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

Migration `0015_console` creates schema `console`, its tables and two roles.

| Role | Grants (complete list) | Deliberately absent |
|---|---|---|
| `agentguard_console` (the running console) | `USAGE` on schema `console`; `accounts`: `SELECT` of every column, `UPDATE (password_hash, must_change_password, initial_password_expires_at, password_changed_at)`; `sessions`: `SELECT`, `INSERT`, `UPDATE (idle_expires_at, revoked_at, revoke_reason)`; `sign_in_throttle`: `SELECT`, `INSERT`, `UPDATE`; `security_events`: `INSERT`, `USAGE` on its sequence | **Any privilege on any table in `public`**; creating, disabling or re-binding an account; any `DELETE`; reading or changing `security_events` |
| `agentguard_gateway` (added) | `USAGE` on schema `console`; `SELECT (id, tenant_id, reviewer_id, status, must_change_password)` on `accounts`; `SELECT (id, account_id, token_hash, idle_expires_at, absolute_expires_at, revoked_at)` on `sessions`; `SELECT (tenant_id, seq, event_id)` on `audit_seals` (0016) | The password hash; any write in schema `console` |
| `agentguard_console_admin` (account CLI) | `USAGE` on both schemas; `SELECT` on `tenants`, `reviewer_principals`; `accounts`: `INSERT`, `SELECT` of every column but the hash, `UPDATE` of status and password columns; `sessions`: `SELECT (id, account_id, revoked_at)`, `UPDATE (revoked_at, revoke_reason)`, `DELETE` of expired rows; `sign_in_throttle`: `SELECT`, `UPDATE`, `DELETE`; `INSERT` on `audit_events` and its sequence | Reading a hash back; reviewer permissions; anything on requests, approvals, orders |

The gateway's new reads are column-level, so a hash cannot reach its process by mistake.
The two capabilities that give a compromised console its power are visible in the table:
`UPDATE (password_hash)` (needed to change one's own password) and `INSERT` on `sessions`.
PostgreSQL cannot express "only the signed-in account" without per-request context
(row-level security, deferred in `GUARANTEES.md`).

### Tables in schema `console`

| Table | Columns |
|---|---|
| `accounts` | `id uuid` PK; `tenant_id uuid`, `reviewer_id uuid` (composite FK to `reviewer_principals(tenant_id, id)`, **unique**: one account per reviewer); `login_name text` (`^[a-z0-9][a-z0-9._-]{2,63}$`, unique across tenants); `password_hash text` (Argon2id PHC string); `status text` (`active`/`disabled`); `must_change_password boolean`; `initial_password_expires_at timestamptz null`; `created_at`, `password_changed_at` |
| `sessions` | `id uuid` PK; `account_id uuid` FK; `token_hash char(64)` unique (SHA-256 of the 256-bit token); `created_at`; `idle_expires_at`; `absolute_expires_at`; `revoked_at null`; `revoke_reason text null` (`SIGN_OUT`, `ROTATED`, `PASSWORD_CHANGED`, `ACCOUNT_DISABLED`, `ACCOUNT_RESET`) |
| `sign_in_throttle` | `kind text` (`account`/`source`), `key_hash char(64)`, PK both; `consecutive_failures int`; `blocked_until timestamptz null`; `updated_at` |
| `security_events` | `id bigserial` PK; `occurred_at`; `event_type`; `account_id uuid null`; `tenant_id uuid null`; `reason_code`; `correlation_id uuid`. Append-only by the same triggers as 0008. The login name that was typed is **never** stored (people type passwords into the wrong field) |

A trigger keeps `accounts.tenant_id`, `reviewer_id` and `login_name` immutable: an account
is never re-bound to another person.

## 5. The console ↔ gateway contract

All routes are under `/internal/v1/console`, JSON, with the two credentials of P2.

| Method and path | Purpose | Notes |
|---|---|---|
| `GET /session` | Who is signed in: tenant name, reviewer name, permitted tools | Called right after sign-in; a disabled reviewer fails here |
| `GET /overview` | Counts: pending, decided in the last 24 h by state, needing an operator | Same tenant and tool filter as the lists |
| `GET /approvals?status&after&limit` | The queue | Same query rules as `/v1/approvals` |
| `GET /approvals/{id}` | The decision screen's data (below) | One `REPEATABLE READ, READ ONLY` transaction |
| `POST /approvals/{id}/approve`, `/reject` | The existing T2, then the existing dispatch | Body exactly `{"args_fingerprint": "<64 hex>"}` |
| `GET /requests?state&after&limit` | History: every request of the tenant for the reviewer's permitted tools | **New visibility** for reviewers: also requests that were allowed or denied automatically |
| `GET /requests/{id}` | One request, its timeline and the verifier's verdict | `verify_chain` and `verify_request_evidence`, run by the gateway |
| `GET /policy` | The published policy version: number, sha256, document | For the Policy Lab |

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

**Review binding.** The confirmation form carries the `args_fingerprint` of the object its
page was rendered from, and the gateway compares it with the stored one before T2
(mismatch: 409 `REVIEW_MISMATCH`, nothing changed). Arguments are immutable, so this does
not protect against a change; it catches a console defect that shows one request and
submits another. It is not a defence against a compromised console.

**Errors.** Bad or missing service token: 401 `UNAUTHORIZED`. Valid token, but no live
session: 401 `SESSION_INVALID`. Another tenant, unpermitted tool, unknown id: the
existing identical 404. The rest is today's problem+json.

**The one change next to T2.** The audit payload of a decision taken through the console
gains one key: `channel: "console"`, set by the gateway. It is a new catalogued shape
(`_T2` plus `channel`) for `action.approved`, `action.rejected`, `action.approval_expired`
and `action.revoked`. The actor stays the human reviewer. API-key decisions keep today's
exact shape, so old chains verify unchanged. No lock, check, order or state changes.

## 6. Accounts and sessions

**Accounts** are created only by the operator, with
`python -m agentguard.cli.accounts create | disable | reset` in the one-shot
`console-admin` container.

- `create --tenant acme --reviewer reviewer-alice --login alice --operator <name>` binds
  one login to one existing reviewer. It prints a random one-time password **once, on
  stdout**, never through logging. It expires after 24 hours.
- The first sign-in leads only to the "choose your password" page: the gateway refuses the
  session of an account with `must_change_password`.
- `reset` issues a new one-time password, re-activates a disabled account, clears its
  throttle and revokes its sessions. `disable` blocks sign-in and revokes every session
  in the same transaction.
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
| Activity | `idle_expires_at` moves to now + 30 min, written at most once a minute, never past the absolute limit |
| Warning | Every page states when the session ends; with JavaScript, a notice 2 minutes before offers "Stay signed in" (WCAG 2.2.1) |
| Absolute limit | 8 hours after sign-in, whatever the activity |
| Password change | Every session of the account is revoked, then a new one is created |
| Sign-out | `POST`; the row is revoked, the cookie cleared; the back button shows no data (`no-store`) |

The browser holds only the opaque token, in a cookie. Nothing is kept in `localStorage`.
All expiry is judged by the database clock.

**Cookie and transport.** `AGENTGUARD_CONSOLE_ORIGIN` is the one exact origin.
- `https://…`: cookie `__Host-ag_console`, `Secure; HttpOnly; SameSite=Strict; Path=/`, plus
  HSTS. TLS is terminated by the operator's own proxy.
- `http://127.0.0.1:<port>` or `http://localhost:<port>`: cookie `ag_console` without
  `Secure`, for the local demo only. (MDN documents that a browser may accept `Secure` on
  `localhost`; we do not depend on it, since support differs between browsers.)
- Any other `http://` origin: the console **refuses to start**.

## 7. Route and role matrix

Console routes. `{lang}` is `es` or `en`. **Tenant** is always derived from the session's
account, never from the URL, a form or a header. "Session" means a live session whose
password has been changed; there is one role, reviewer. Every `POST` requires the exact
`Origin`, and, with a session, the CSRF token.

| Method and path | Purpose | Auth | CSRF | Idempotency of writes | Gateway call | Event produced |
|---|---|---|---|---|---|---|
| `GET /` | Redirect to `/{lang}/` by `Accept-Language` | none | — | — | — | — |
| `GET /{lang}/sign-in` | Form | none | — | — | — | — |
| `POST /{lang}/sign-in` | Sign in | none | Origin | Each success makes a new session | `GET /session` | `security_events`: `sign_in.succeeded`, `.failed` or `.throttled` |
| `POST /{lang}/sign-out` | Sign out | any session | yes | Repeating is harmless | — | `session.revoked` |
| `GET /{lang}/password` | Form | any session | — | — | — | — |
| `POST /{lang}/password` | Change own password (current one required) | any session | yes | A repeat fails on the old password | — | `password.changed` |
| `GET /{lang}/` | Overview | session | — | — | `GET /overview` | — |
| `GET /{lang}/approvals` | Queue; filter by status | session | — | — | `GET /approvals` | — |
| `GET /{lang}/approvals/{id}` | Decision screen, or its result | session | — | — | `GET /approvals/{id}` | — |
| `GET /{lang}/approvals/{id}/approve`, `…/reject` | Confirmation page; changes nothing | session | — | — | `GET /approvals/{id}` | — |
| `POST /{lang}/approvals/{id}/approve` | Approve | session | yes | One-shot transition on the approval; a repeat is 409 and shows the stored state | `POST …/approve` | `audit_events`: `action.approved` (or `.approval_expired`, `.revoked`), then T3 and T4's |
| `POST /{lang}/approvals/{id}/reject` | Reject | session | yes | As above | `POST …/reject` | `action.rejected` (or `.approval_expired`) |
| `GET /{lang}/requests` | History | session | — | — | `GET /requests` | — |
| `GET /{lang}/requests/{id}` | Request and timeline | session | — | — | `GET /requests/{id}` | — |
| `GET /{lang}/policy-lab` | Form | session | — | — | `GET /policy` | — |
| `POST /{lang}/policy-lab` | Compare a draft | session | yes | Writes nothing | `GET /policy` | none |
| `GET /static/{digest}/{name}` | CSS, JavaScript, icons | none | — | — | — | — |
| `GET /healthz`, `GET /readyz` | Liveness; database and gateway reachable | none | — | — | `GET /healthz` | — |

- Anything else is a fixed 404 page. Another tenant's id, an unknown id and a malformed id
  give the same page. No `GET` changes anything.
- Agents have no account and no session. An API key sent to the console is ignored.
- Operators use the CLIs. An operator who needs the console uses a reviewer's account
  bound to their own reviewer principal.
- The matrix is kept as data in a test: a route that is not in it, or whose
  authentication differs, fails `make verify`.

### CSRF and cross-origin rules
Cookies are not isolated by port and `SameSite` ignores ports, so another local service on
`127.0.0.1` counts as "same site". The controls that matter are therefore:
1. the `Origin` of every `POST` equals the configured origin, port included; a missing or
   `null` origin is refused;
2. a per-session token in every form: `HMAC-SHA256(session token, "ag-console-csrf-v1")`,
   never stored, and useless for finding the session token;
3. the `Host` header equals the configured one (DNS rebinding);
4. `SameSite=Strict`, as an additional layer only.

## 8. Screens and their states

A decision takes three steps: the queue, the decision screen, and a confirmation page that
repeats the amount, the order, the customer and the consequence (WCAG 3.3.4, for approve
and reject alike). After the `POST` the browser is redirected to the decision screen,
which **reads the result from the gateway**. A result is never taken from the URL, the
form or the `POST` answer.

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
| `REVOKED`, `REVOKED` | Withdrawn by an operator or a policy change. Nothing was refunded | — |
| any other pair | "Inconsistent record. An operator must check it." | — |

"Nothing was refunded" is written only where the state machine guarantees it, never for
`UNKNOWN`, `EXECUTING` or `AUTHORIZED`.

Every list and screen also defines: **empty** ("Nothing is waiting for you", with the time
of the last read), **loading** (with JavaScript the button is disabled and says
"Sending…"; without it, the browser's own indicator), **gateway unavailable** (no stale
data shown), **session ended** (sign in again; nothing was sent), and **not found**. Error
pages carry the correlation id as a "Reference".

### Races
The gateway's transactions settle every case; the console only reports.

| Race | Settled by | What the reviewer sees |
|---|---|---|
| Two reviewers, approve and reject | T2's request and approval locks: the first commit wins, the other gets 409 `APPROVAL_NOT_PENDING` | "Bob already rejected this at 12:04. Your decision was not recorded" and the stored state |
| Approve against the deadline | T2's clock reading after the locks; T3's cap; T4's `authorized_at` | Expired; or approved and not carried out, if the deadline passed between T2 and T4 |
| Approve against a policy or action revocation | The policy advisory lock and the request lock | Withdrawn; or the final result, if the execution committed first |
| Double click or double submit | The same T2 rule | The second answer is a 409 whose stored decision is the reviewer's own, shown as "You approved this", not as an error |
| The answer to an approve is lost | Nothing to settle: T2 and T4 committed or not | **"We could not confirm the result"**, and a link that reads the stored state. The console never re-sends a decision |
| Sign-out or disabling during an approve | The check happens before T2 | The decision stands and is audited |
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
  same page. `GET /` picks by `Accept-Language`, else Spanish (an open question).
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
`SELECT, INSERT` on `audit_seals`. Nothing else writes `audit_seals`.

For each tenant, in short transactions of at most 500 events:
1. take the sealer's own advisory lock for the tenant (a new namespace; a second sealer
   exits with `LOCKED`). No core transaction ever takes it;
2. read the head: the last `(seq, digest)` of the tenant;
3. select the tenant's events **that have no seal**, ordered by `id`;
4. append one seal per event with `seq = head + 1, …` and commit.

Step 3 is the correction to the usual design. Because ids can commit out of order (context,
fact 4), `WHERE id > last` would skip an event for ever. With the anti-join a late event is
sealed by the next pass, with a higher `seq` than a neighbour with a higher `id`. Order
**within one request** is preserved: a request's events are written by transactions
serialized on its row lock. The implementing task proves this with a concurrency test.

The sealer takes no row lock and only reads core data, so it can neither block nor
deadlock a core transaction.

### Data model (migration `0016_audit_seals`)

`audit_seals`: `tenant_id uuid`, `seq bigint` (PK both; `seq ≥ 1`); `event_id bigint` UNIQUE;
`event_digest char(64)`; `prev_digest char(64)`; `digest char(64)`; `encoding smallint`;
`sealed_at timestamptz`. Append-only through the same two triggers as `audit_events`.
There is no foreign key to `audit_events`, on purpose: a seal must outlive a deleted event.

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
last checkpoint, and not sealed.

### What each piece proves

| Situation | Detected? |
|---|---|
| An event changed, deleted, or moved, at or before the last retained checkpoint | **Yes** |
| An event inserted between sealed ones | **Yes**: seals cannot be renumbered. Left unsealed, it is listed as such; sealed later, it gets a late `seq`, and an old time or id is reported as a warning |
| Seals and events both rewritten consistently, checkpoint retained and key safe | **Yes**: the head at the checkpoint's `seq` differs |
| The end of the chain cut off, before the last checkpoint | **Yes** |
| The end cut off, or events changed and re-sealed, **after** the last checkpoint | **No** |
| An event changed or deleted **before it was sealed** | **Not by the seals**. `verify_chain` may notice a gap |
| A full rewrite by someone who holds the data, the key **and** every retained checkpoint | **No** |
| A false but well-formed event inserted by a compromised service, then sealed | **No**. Sealing proves that nothing changed *since* it was sealed, not that it was true |
| A gap in `audit_events.id` | Means nothing: rolled-back transactions leave gaps |

**Events from before 0016** are sealed on the first run, in id order. From the first
checkpoint on, the chain vouches that they have not changed *since then*; it says nothing
about the time before.

**Coexistence.** The append-only triggers prevent ordinary writes, `verify_chain` and
`verify_request_evidence` check meaning, and the seals check that nothing changed. All
three stay, and none replaces another.

**Failure modes.**

| Failure | Effect |
|---|---|
| The sealer does not run | The window grows; nothing else is affected. The console and the verifier show it |
| It crashes in a batch | That transaction rolls back; the next pass continues |
| Two sealers | The second stops with `LOCKED` |
| The seal role is stolen | It can append wrong seals, which the verifier reports. It cannot change events or hide a change |
| The key is lost | Make a new one; old checkpoints stay verifiable with the old public key |
| The key is stolen | The thief can sign false checkpoints; the retained ones still contradict a rewrite |

**In the console** the timeline shows "Sealed, no. 42" or "Not sealed yet" beside each
event, with a short explanation. It is information, not proof: the proof is the offline
verifier, because the console reads the same database that would have been altered.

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
  compares row counts of every table before and after.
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

Covered in a real browser, in both languages, at desktop and phone width: sign-in,
forced password change, fixation, sign-out and the back button, idle and absolute expiry;
CSRF from another port and with a `null` origin; markup in a customer name; framing; a CSP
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
| 10–35 s | Decision, confirmation (Spanish, phone width) | Alice reads amount, customer, reason, the total on the order and the deadline, and approves. The screen shows "Approved and refunded" |
| 35–45 s | History | 300.00 € on order-4 was denied by the policy; a repeated request with the same key is one entry, not two |
| 45–60 s | Timeline (English), then the terminal | Asked, held, approved by Alice, carried out; the sealed numbers; the offline verifier exits 0 |

A second, separate walkthrough shows the uncomfortable cases: expired, decided by someone
else, approved but not carried out, and result unknown.

## 17. What v0.2 does not claim

- Not production-ready, not certified, not for real money or real personal data.
- Not safe against a compromised console: it can act as reviewers who have accounts and
  can mislead them. It is bounded, not prevented (P2).
- Not "immutable" audit. Changes are detected up to the last retained checkpoint, with the
  exceptions of section 12. Nothing is prevented, and no event is proven true.
- Not multi-factor, not single sign-on; no self-service recovery.
- No protection against a reviewer who decides badly, or against stolen credentials used
  within the reviewer's permissions.
- The Policy Lab predicts nothing about real traffic.
- WCAG 2.2 AA is a target. Docker, the host, PostgreSQL and the operator are still trusted.
- G1–G8 are unchanged: the console adds no guarantee to the core and removes none.

## 18. Open questions

For the Product Owner (recommendations in `REPORT_TASK-037.md`): the approval time limit
given that nothing notifies the reviewer; the Spanish form of address and default
language; whether a rejection needs a reason; reviewers seeing the tenant's whole refund
history; local demo only, or a hosted one.

For the external reviewer:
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

## Sources
Read on 2026-12-13: NIST SP 800-63B-4 (§3.1.1.2 passwords, §3.2.2 rate limiting); RFC 9106
§4; the WHATWG Fetch standard ("append a request `Origin` header"); argon2-cffi's API page;
MDN `Set-Cookie`; WCAG 2.2 (2.2.1, 2.5.8, 3.3.4, 3.3.8). Not verified, and to be checked in
the implementing tasks: the licences and current versions of the new dependencies, and the
behaviour of `Secure` cookies on loopback in each browser.
