"""Signing in and changing a password (ADR-004 §6 "Throttling", "Credential lifecycle";
Amendment 1, DR-02 and DR-07; TASK-042).

**Sign-in.** Every attempt, whatever it is, does the same things in the same order: one
lookup, one password verification through the gate, one transaction. The verification is a
real one for an active account only; a malformed input, an unknown name, a disabled or
hard-stopped account and a request during a wait are verified against the dummy hash. So
neither the answer nor the work tells which case it was, and `Attempt` has one value for all
of them. (A malformed input needs no lookup: it says nothing about any account.)

The password is checked **outside any lock**. The transaction that creates the session then
requires that nothing changed since (`ConsoleStore.sign_in`).

**What counts.** A failure counts for the source address and for the name. Only a checked
and wrong password of an existing account can reach the hard stop. These count for the
source only, so that they can never be part of the 100:
- a malformed input: no password was checked;
- credentials that changed between the check and the sign-in: the password had been right.

`BUSY` (the hashing gate is full) counts nothing: the password was not checked.

**Changing a password** (TASK-043) checks the current one under the same account counter: a
stolen session is no way to guess it. A wrong one counts like a wrong one at the sign-in, up
to the hard stop; during a wait or a hard stop nothing is checked against the real hash, and
the answer is the wait. The source does not count: the person has signed in. The counter is
read again after the check, and once more under the account's lock, so a request that ran
beside the one that crossed the limit learns nothing either.

Nothing here logs. The operator's record is `console.security_events`, with ids and fixed
codes.
"""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Final

from pydantic import SecretStr

from agentguard.console.passwords import (
    Passwords,
    Refusal,
    check_new_password,
    has_password_form,
    needs_rehash,
    normalize,
)
from agentguard.console.session import SessionView, new_session_token, token_hash
from agentguard.console.store import (
    ChangeOutcome,
    ConsoleDatabase,
    Failure,
    Lifetime,
    PasswordChange,
    SignIn,
    StoreUnavailableError,
    ThrottleKeys,
)
from agentguard.console.work_gate import BUSY, Busy, WorkGate
from agentguard.domain.accounts import (
    SessionKind,
    SignInReason,
    account_throttle_key,
    source_throttle_key,
    unknown_login_throttle_key,
    valid_login_name,
)

_WAITS: Final = frozenset({SignInReason.ACCOUNT_WAIT, SignInReason.SOURCE_WAIT})


class Attempt(Enum):
    """A refused sign-in, as far as the person may know."""

    FAILED = "failed"
    WAIT = "wait"


@dataclass(frozen=True, slots=True)
class NewSession:
    token: str = field(repr=False)
    kind: SessionKind


class ChangeRefusal(StrEnum):
    """Why a password was not changed, besides the rules of `Refusal`. `catalogue` has a
    sentence for each; WAIT has the sign-in page's one, and SESSION_ENDED leads to the sign-in
    page instead."""

    CURRENT_IS_WRONG = "CURRENT_IS_WRONG"
    CONFIRMATION_DIFFERS = "CONFIRMATION_DIFFERS"
    SAME_AS_CURRENT = "SAME_AS_CURRENT"
    WAIT = "WAIT"
    SESSION_ENDED = "SESSION_ENDED"


class Credentials:
    """One per process: it holds the process's only hashing gate."""

    def __init__(
        self,
        database: ConsoleDatabase,
        passwords: Passwords,
        gate: WorkGate,
        service_token: SecretStr,
        lifetime: Lifetime,
    ) -> None:
        self._database = database
        self._passwords = passwords
        self._gate = gate
        self._service_token = service_token
        self._lifetime = lifetime

    async def _verify(self, stored_hash: str | None, password: str) -> bool | Busy:
        """Exactly one verification; None is the dummy hash."""
        return await self._gate.run(lambda: self._passwords.verify(stored_hash, password))

    async def sign_in(
        self,
        *,
        login: str,
        password: str,
        peer_address: str,
        presented_tokens: Sequence[str],
        correlation_id: uuid.UUID,
    ) -> NewSession | Attempt | Busy:
        source_key = source_throttle_key(peer_address)
        if not valid_login_name(login) or not has_password_form(password):
            if await self._verify(None, password) is BUSY:
                return BUSY
            # The name is not looked up, let alone hashed into a key: it may be a password.
            malformed = Failure(SignInReason.MALFORMED, source_key, None, False, None, None)
            await self._database.record_failure(malformed, correlation_id)
            return Attempt.FAILED

        keys = ThrottleKeys(
            account=account_throttle_key(login),
            unknown_login=unknown_login_throttle_key(self._service_token.get_secret_value(), login),
            source=source_key,
        )
        lookup = await self._database.look_up(login, keys)
        account = lookup.account
        reason: SignInReason | None = lookup.waiting
        if reason is None and account is None:
            reason = SignInReason.UNKNOWN_LOGIN
        elif reason is None and account is not None and not account.active:
            reason = SignInReason.ACCOUNT_DISABLED
        elif reason is None and lookup.hard_stopped:
            reason = SignInReason.HARD_STOPPED

        real_hash = account.password_hash if account is not None and reason is None else None
        verified = await self._verify(real_hash, password)
        if verified is BUSY:
            return BUSY

        new_token = new_session_token()
        if reason is None and account is not None:
            if verified is True:
                request = SignIn(
                    account=account,
                    account_key=lookup.account_key,
                    source_key=source_key,
                    token_hash=token_hash(new_token),
                    presented_hashes=[token_hash(token) for token in presented_tokens],
                )
                outcome = await self._database.sign_in(request, self._lifetime, correlation_id)
                if isinstance(outcome, SessionKind):
                    await self._rehash(account.account_id, account.password_hash, password)
                    return NewSession(new_token, outcome)
                reason = outcome
            else:
                reason = SignInReason.WRONG_PASSWORD
        if reason is None:  # no account and no reason: cannot happen
            raise AssertionError("a refused sign-in without a reason")

        if reason in _WAITS:
            await self._database.record_waiting(lookup, reason, correlation_id)
            return Attempt.WAIT
        failure = Failure(
            reason=reason,
            source_key=source_key,
            account_key=(
                None if reason is SignInReason.CREDENTIALS_CHANGED else lookup.account_key
            ),
            verified=reason is SignInReason.WRONG_PASSWORD,
            account_id=None if account is None else account.account_id,
            tenant_id=None if account is None else account.tenant_id,
        )
        counted = await self._database.record_failure(failure, correlation_id)
        return Attempt.FAILED if counted else Attempt.WAIT

    async def _rehash(self, account_id: uuid.UUID, verified_hash: str, password: str) -> None:
        """After a successful sign-in, if our Argon2id constants changed since the hash was
        made. The session exists already: a full gate or a database error only leaves the old
        hash for the next time."""
        if not needs_rehash(verified_hash):
            return
        new_hash = await self._gate.run(lambda: self._passwords.hash(password))
        if isinstance(new_hash, Busy):
            return
        try:
            await self._database.replace_hash(account_id, verified_hash, new_hash)
        except StoreUnavailableError:
            return  # logged by the store

    async def change_password(
        self,
        session: SessionView,
        *,
        current: str,
        new: str,
        confirmation: str,
        correlation_id: uuid.UUID,
    ) -> NewSession | Refusal | ChangeRefusal | Busy:
        account_id = session.account_id
        account_key = account_throttle_key(session.login_name)

        async def blocked(reason: SignInReason) -> ChangeRefusal:
            await self._database.record_password_blocked(account_id, reason, correlation_id)
            return ChangeRefusal.WAIT

        check = await self._database.password_check(account_id, account_key)
        usable = check is not None and check.blocked is None
        verified = await self._verify(check.password_hash if check and usable else None, current)
        if isinstance(verified, Busy):
            return verified
        if check is None:  # accounts are never deleted
            return ChangeRefusal.SESSION_ENDED
        if check.blocked is not None:
            return await blocked(check.blocked)
        if not verified:
            counted = await self._database.record_wrong_password(
                account_id, account_key, correlation_id
            )
            return ChangeRefusal.CURRENT_IS_WRONG if counted else ChangeRefusal.WAIT
        # The answers below say that the current password was right.
        again = await self._database.password_check(account_id, account_key)
        if again is not None and again.blocked is not None:
            return await blocked(again.blocked)
        if new != confirmation:
            return ChangeRefusal.CONFIRMATION_DIFFERS
        refusal = check_new_password(new, session.login_name)
        if refusal is not None:
            return refusal
        if normalize(new) == normalize(current):
            return ChangeRefusal.SAME_AS_CURRENT
        new_hash = await self._gate.run(lambda: self._passwords.hash(new))
        if isinstance(new_hash, Busy):
            return new_hash
        token = new_session_token()
        change = PasswordChange(
            account_id=account_id,
            account_key=account_key,
            session_id=session.session_id,
            generation=session.generation,
            password_hash=new_hash,
            token_hash=token_hash(token),
        )
        outcome = await self._database.change_password(change, self._lifetime, correlation_id)
        if outcome is ChangeOutcome.SESSION_ENDED:
            return ChangeRefusal.SESSION_ENDED
        if outcome is ChangeOutcome.BLOCKED:
            return await blocked(SignInReason.ACCOUNT_WAIT)
        return NewSession(token, SessionKind.FULL)
