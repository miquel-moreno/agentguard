"""The browser tests (TASK-040; ADR-004 §15): Chromium against the running console.

They run only in the Compose service `browser`, started by `scripts/console-browser`
(owner and CI; docs/BROWSER_TESTS.md). `make verify` does not run them: this folder is not in
pytest's `testpaths`. No module here imports Playwright or axe when it is imported, so
tests/unit/test_browser_suite.py can collect the suite where neither is installed.
"""
