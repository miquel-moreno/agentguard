"""The one check of a service-to-service bearer token (executor token, console token).

Standard library only. Moved from `agentguard.executor.main` in TASK-039 so that the
gateway's console routes use the same check as the executor.
"""

import hmac


def token_matches(header_values: list[str], expected: bytes) -> bool:
    """True iff there is exactly one `Bearer <token>` header and the token equals
    `expected`. Always runs one constant-time comparison. A missing, repeated or
    ambiguous `Authorization` header never matches."""
    provided = b""
    if len(header_values) == 1:
        scheme, separator, token = header_values[0].partition(" ")
        if separator and scheme.lower() == "bearer":
            provided = token.encode("utf-8", errors="replace")
    # An empty provided token never matches: `expected` has at least 32 characters.
    return hmac.compare_digest(provided, expected) and bool(provided)
