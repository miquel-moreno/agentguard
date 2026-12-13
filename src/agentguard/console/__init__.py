"""The reviewer console (ADR-004): a separate process that handles browsers and decides nothing.

TASK-039 is its skeleton: settings, headers, Host and Origin rules, the cookie contract,
the route matrix, the theme, two languages, the static files and the visual shell. TASK-041
adds the password rules (`passwords`, `work_gate`) and a database login that only `/readyz`
uses (`store`). No page signs anybody in yet (TASK-042).

It never imports `agentguard.persistence`, `agentguard.executor` or `agentguard.api`, and
only `store` imports `agentguard.db` (tests/unit/console/test_console_packaging.py).
"""
