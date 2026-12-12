"""The agent's entry point (TASK-031): `python -m agentguard_agent`.

The `agent-sandbox` service's command (`compose.demo.yaml`); the owner runs it
interactively with `docker compose … run --rm agent-sandbox` (docs/DEMO.md).

1. The configuration from the process environment (`AgentConfig.from_env(os.environ)`;
   this module is the only one that reads `os.environ`). A `ConfigError` → its fixed
   message on stderr, exit **2**.
2. The orchestrator (`build_orchestrator`, which opens the journal first). The journal
   held by another process → `journal is in use by another process`, exit **3**; a
   journal bound to another gateway URL (TASK-035) → `journal is bound to a different
   gateway`, exit **2**, before any recovery; any other failure → `agent could not
   start (<TypeName>)`, exit **1**.
3. `recover()`, then one summary line of counts:
   `recovery attempted=<n> resolved=<n> unresolved=<n> deferred=<n>`.
4. A line loop on stdin. A blank line is skipped; `/recover` runs recovery again (one
   summary line); `/quit` or the end of input exits **0**; a line longer than
   `MAX_LINE_CHARS` (4,000) is refused with `LINE_TOO_LONG` and never sent (it is read
   in bounded pieces and discarded whole); any other line is a user message and its
   answer is printed.
5. `KeyboardInterrupt` → `interrupted` on stderr, exit **130**; any other exception →
   `agent stopped (<TypeName>)`, exit **1**. In every case the journal (its lock) and
   the clients are closed first.

Nothing here prints a key, an id, a body, an exception's text or a traceback: only the
fixed lines above, the counts and the assistant's answers. Logging is left to Python's
default (warnings of the orchestrator's fixed lines on stderr); the SDK's and the HTTP
libraries' loggers are at WARNING (`config.quiet_sdk_loggers`).
"""

import os
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Final, TextIO

from agentguard_agent.config import AgentConfig, ConfigError, build_orchestrator
from agentguard_agent.journal import JournalBindingError, JournalLockedError
from agentguard_agent.orchestrator import Orchestrator, RecoverySummary

MAX_LINE_CHARS: Final = 4_000
RECOVER: Final = "/recover"
QUIT: Final = "/quit"
LINE_TOO_LONG: Final = f"message refused: longer than {MAX_LINE_CHARS} characters; nothing was sent"
INVALID_ARGUMENTS: Final = "error: invalid arguments"
INTERRUPTED: Final = "interrupted"
PROMPT: Final = "> "

EXIT_OK: Final = 0
EXIT_FAILED: Final = 1
EXIT_CONFIGURATION: Final = 2
EXIT_JOURNAL_LOCKED: Final = 3
EXIT_INTERRUPTED: Final = 130

Factory = Callable[[AgentConfig], Orchestrator]


class _TooLong:
    """A line over the bound (already discarded)."""


_TOO_LONG: Final = _TooLong()


def summary_line(summary: RecoverySummary) -> str:
    return (
        f"recovery attempted={summary.attempted} resolved={summary.resolved}"
        f" unresolved={summary.unresolved} deferred={summary.deferred}"
    )


def _type_name(error: BaseException) -> str:
    name = type(error).__name__
    return name if name.isascii() and name.isidentifier() and len(name) <= 64 else "OTHER"


def read_lines(stream: TextIO, limit: int = MAX_LINE_CHARS) -> Iterator[str | _TooLong]:
    """Each line without its line end, or `_TOO_LONG` for a line over `limit` characters
    (read in pieces of at most `limit + 1`, never held whole)."""
    while True:
        piece = stream.readline(limit + 1)
        if piece == "":
            return
        if piece.endswith("\n"):
            line = piece[:-1].removesuffix("\r")
            yield line if len(line) <= limit else _TOO_LONG
            continue
        if len(piece) <= limit:  # the last line, without a line end
            yield piece.removesuffix("\r")
            return
        while piece and not piece.endswith("\n"):  # discard the rest of this line
            piece = stream.readline(limit + 1)
        yield _TOO_LONG


def _session(orchestrator: Orchestrator, stdin: TextIO, stdout: TextIO) -> None:
    def say(text: str) -> None:
        print(text, file=stdout, flush=True)

    def prompt() -> None:
        if stdin.isatty():
            print(PROMPT, end="", file=stdout, flush=True)

    say(summary_line(orchestrator.recover()))
    prompt()
    for line in read_lines(stdin):
        if isinstance(line, _TooLong):
            say(LINE_TOO_LONG)
        elif line.strip() == "":
            pass
        elif line.strip() == QUIT:
            return
        elif line.strip() == RECOVER:
            say(summary_line(orchestrator.recover()))
        else:
            say(orchestrator.handle_user_message(line))
        prompt()


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    factory: Factory = build_orchestrator,
) -> int:
    arguments = sys.argv[1:] if argv is None else list(argv)
    err = sys.stderr if stderr is None else stderr

    def fail(text: str, code: int) -> int:
        print(text, file=err, flush=True)
        return code

    if arguments:
        return fail(INVALID_ARGUMENTS, EXIT_CONFIGURATION)
    try:
        config = AgentConfig.from_env(os.environ if environ is None else environ)
    except ConfigError as error:
        return fail(str(error), EXIT_CONFIGURATION)
    try:
        orchestrator = factory(config)
    except JournalLockedError as error:
        return fail(str(error), EXIT_JOURNAL_LOCKED)
    except JournalBindingError as error:  # another gateway's journal: nothing was sent
        return fail(str(error), EXIT_CONFIGURATION)
    except KeyboardInterrupt:
        return fail(INTERRUPTED, EXIT_INTERRUPTED)
    except Exception as error:  # a fixed line with the type name, never the text
        return fail(f"agent could not start ({_type_name(error)})", EXIT_FAILED)
    try:
        try:
            _session(
                orchestrator,
                sys.stdin if stdin is None else stdin,
                sys.stdout if stdout is None else stdout,
            )
        finally:
            orchestrator.close()
    except KeyboardInterrupt:
        return fail(INTERRUPTED, EXIT_INTERRUPTED)
    except Exception as error:  # a fixed line with the type name, never the text
        return fail(f"agent stopped ({_type_name(error)})", EXIT_FAILED)
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
