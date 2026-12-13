"""The reviewer console (ADR-004): a separate process that handles browsers and decides nothing.

TASK-039 is its skeleton: settings, headers, Host and Origin rules, the cookie contract,
the route matrix, the theme, two languages, the static files and the visual shell. It has
no accounts, no sessions, no data and no database access yet.

It never imports `agentguard.persistence`, `agentguard.executor`, `agentguard.api` or
`agentguard.db` (tests/unit/console/test_console_guards.py).
"""
