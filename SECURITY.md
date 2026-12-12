# Security policy

## Reporting a vulnerability

Please report it privately, through GitHub's private vulnerability reporting: on this
repository, **Security → Advisories → Report a vulnerability** (the page
`/security/advisories/new` of the repository). **Do not open a public issue, pull request
or discussion** for a vulnerability, and do not include real credentials or personal data
in the report.

Useful in a report: the commit, the component (gateway, executor, an operator CLI, the
demo agent or its cage), the steps to reproduce on the dev stack or the demo profile, and
which guarantee or threat it touches ([`docs/GUARANTEES.md`](docs/GUARANTEES.md),
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)).

This is a small project maintained by one person: reports are read, but there is no
response-time commitment. A confirmed issue is fixed on `main` with a regression test, and
credited in the advisory if you wish.

## Scope

AgentGuard v0.1 is a **synthetic demo**: generated secrets, synthetic tenants, customers
and orders, and synthetic effects (a refund is a database row; no money moves and no
external system is called). It is not meant to run in production or with real data.

In scope: the code in this repository (`src/agentguard`, `migrations/`,
`examples/agent/`, `scripts/`, the Compose files and the Dockerfile), and any way to break
a guarantee of [`docs/GUARANTEES.md`](docs/GUARANTEES.md) within its stated assumptions,
or to get the demo agent out of its cage ([`docs/DEMO.md`](docs/DEMO.md)).

Out of scope: the limits the documentation already states (trusted services, a stolen
service login, the database owner or a superuser, forged but consistent audit events,
prompt injection that stays within the policy; see "Deferred" in
[`docs/GUARANTEES.md`](docs/GUARANTEES.md) and the residual risks in
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)); the development secrets of
`compose.yaml`, which are public on purpose and refused with `AGENTGUARD_ENV=prod`;
third-party services (the model provider, GitHub); denial of service by volume.

## No bug bounty

There is **no bug bounty** and no reward of any kind. Please test only against your own
local stack, never against systems you do not own.

## Supported versions

Only the latest commit on `main` (and, once tagged, the latest release) is supported.
