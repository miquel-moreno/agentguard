"""Startup checks shared by every operator CLI (and `python -m agentguard.seed`).

Test pause points (`agentguard.testing.hooks`) exist only for the test suite. A CLI
started with AGENTGUARD_TEST_HOOKS=1 outside AGENTGUARD_ENV=test refuses to run: one
fixed message on stderr, exit 2, nothing touched.
"""

import sys
from typing import Final

from agentguard.config import (
    TEST_HOOKS_OUTSIDE_TEST_MESSAGE,
    ConfigurationError,
    Settings,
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
