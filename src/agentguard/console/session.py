"""Where the console's session will plug in (TASK-042). No session exists yet.

`create_app` takes a `SessionLookup`; the default finds none. Forms that behave differently
with a session (`forms.read_post_form`) already go through it, so TASK-042 replaces the
lookup and changes no form code.
"""

from collections.abc import Callable
from dataclasses import dataclass, field

from starlette.requests import Request


@dataclass(frozen=True)
class SessionView:
    """What a page may know about the live session."""

    csrf_token: str = field(repr=False)  # the per-session form token (ADR-004 §7)


SessionLookup = Callable[[Request], SessionView | None]


def no_session(_request: Request) -> SessionView | None:
    return None
