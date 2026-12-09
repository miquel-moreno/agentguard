"""Startup checks shared by every operator CLI, `python -m agentguard.seed` and the
Alembic environment (`migrations/env.py`).

- Test pause points (`agentguard.testing.hooks`) exist only for the test suite. A CLI
  started with AGENTGUARD_TEST_HOOKS=1 outside AGENTGUARD_ENV=test refuses to run.
- With AGENTGUARD_ENV=prod, the owner URL (AGENTGUARD_ADMIN_DATABASE_URL) must not hold
  a development password: a compose.yaml default, `dev-only-*` or shorter than 16
  characters (`agentguard.config.ADMIN_SECRETS`; the same list, rule and message as the
  service secrets; TASK-021).

Either refusal is one fixed message on stderr (never a value), exit 2, before any engine
is built: nothing touched.
"""

import sys
from typing import Final

from agentguard.config import (
    ADMIN_SECRETS,
    TEST_HOOKS_OUTSIDE_TEST_MESSAGE,
    ConfigurationError,
    Settings,
    refuse_development_secrets,
    refuse_test_hooks_outside_test,
)

EXIT_REFUSED: Final = 2
TEST_HOOKS_REFUSED_MESSAGE: Final = f"error: {TEST_HOOKS_OUTSIDE_TEST_MESSAGE}"


def refuse_unsafe_test_hooks(settings: Settings) -> None:
    """Exit 2 with a fixed message if test hooks are on outside the `test` env."""
    try:
        refuse_test_hooks_outside_test(settings)
    except ConfigurationError:
        print(TEST_HOOKS_REFUSED_MESSAGE, file=sys.stderr)
        raise SystemExit(EXIT_REFUSED) from None


def refuse_unsafe_startup(settings: Settings) -> None:
    """Every startup check of a process that connects as the migration owner: test hooks
    outside `test`, then (prod only) a development owner password. Exit 2 with a fixed
    message on the first that fails."""
    refuse_unsafe_test_hooks(settings)
    try:
        refuse_development_secrets(settings, ADMIN_SECRETS)
    except ConfigurationError as error:
        print(f"error: {error}", file=sys.stderr)  # a fixed text, never the value
        raise SystemExit(EXIT_REFUSED) from None
