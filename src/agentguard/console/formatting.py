"""Amounts and times as a person reads them (ADR-004 §11; TASK-043). Pure.

**Amounts** are integer minor units from the gateway and stay integers: the decimal point is
placed with the currency's exponent, never by dividing into a float. A currency that the table
does not have is shown in minor units and says so, because its exponent would be a guess.
Every figure has its code beside it (`Money.code_beside`); inside a sentence an amount has its
symbol only.

**Times** are the database clock's, shown in the configured zone with its abbreviation, and
with their UTC value for `<time datetime>`. The date is added when it is not the day on which
the page was read. Since TASK-044 the hero, the inbox, the confirmation page and a decision's
time say which day in words (`Clock.day`): "a las 00:12 CET" today, "mañana a las 00:12 CET"
tomorrow, and the date on any other day (`review.when`).
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Final
from zoneinfo import ZoneInfo

# ISO 4217 exponents.
EXPONENTS: Final = {
    "AUD": 2,
    "CAD": 2,
    "CHF": 2,
    "CLP": 0,
    "EUR": 2,
    "GBP": 2,
    "JPY": 0,
    "KWD": 3,
    "MXN": 2,
    "SEK": 2,
    "USD": 2,
}
# Only symbols that name one currency in both languages. "$" would not, so USD has its code.
_SYMBOLS: Final = {"EUR": "€", "GBP": "£"}
# (thousands, decimals)
_SEPARATORS: Final = {"es": (".", ","), "en": (",", ".")}
_MINOR_UNITS: Final = {
    "es": "{number}{gap}unidades mínimas de {code}",
    "en": "{number}{gap}minor units of {code}",
}
_NO_BREAK: Final = chr(0xA0)  # an amount never breaks before its unit
_MINUTE: Final = timedelta(minutes=1)
_DAY: Final = timedelta(days=1)


class Day(Enum):
    """Which words a time takes (TASK-044): "at 00:12", "tomorrow at 00:12", or a date."""

    TODAY = "today"
    TOMORROW = "tomorrow"
    OTHER = "other"


@dataclass(frozen=True)
class Money:
    text: str
    code: str

    @property
    def code_beside(self) -> str | None:
        """The code to write beside `text`, unless `text` already says it."""
        return None if self.code in self.text else self.code


def _grouped(number: int, separator: str) -> str:
    return f"{number:,}".replace(",", separator)


def money(minor: int, code: str, language: str) -> Money:
    """`6000 EUR` is `60,00 €` in Spanish and `€60.00` in English."""
    if minor < 0:
        raise ValueError("an amount is never negative")
    thousands, decimals = _SEPARATORS[language]
    exponent = EXPONENTS.get(code)
    if exponent is None:
        number = _grouped(minor, thousands)
        sentence = _MINOR_UNITS[language]
        return Money(sentence.format(number=number, gap=_NO_BREAK, code=code), code)
    units, rest = divmod(minor, 10**exponent)
    number = _grouped(units, thousands)
    if exponent:
        number += f"{decimals}{rest:0{exponent}d}"
    symbol = _SYMBOLS.get(code)
    if language == "es":
        return Money(f"{number}{_NO_BREAK}{symbol or code}", code)
    return Money(f"{symbol}{number}" if symbol else f"{code}{_NO_BREAK}{number}", code)


@dataclass(frozen=True)
class Clock:
    """Shows the times of one page, read at `observed_at`."""

    zone: ZoneInfo
    observed_at: datetime

    def text(self, value: datetime) -> str:
        """`13:45 CET`, or `2026-12-13 13:45 CET` on another day."""
        local = value.astimezone(self.zone)
        same_day = local.date() == self.observed_at.astimezone(self.zone).date()
        return local.strftime("%H:%M %Z" if same_day else "%Y-%m-%d %H:%M %Z")

    def day(self, value: datetime) -> Day:
        """`value`'s day in the zone, from the page's: today, tomorrow or another one. By the
        local calendar, so a change of the clocks (DST) moves nothing to another day."""
        local = value.astimezone(self.zone).date()
        today = self.observed_at.astimezone(self.zone).date()
        if local == today:
            return Day.TODAY
        if local == today + _DAY:
            return Day.TOMORROW
        return Day.OTHER

    def time_of_day(self, value: datetime) -> str:
        """`00:12 CET`: the time and the zone's abbreviation at that time."""
        return value.astimezone(self.zone).strftime("%H:%M %Z")

    def date(self, value: datetime) -> str:
        """`2026-12-13`, in the zone."""
        return value.astimezone(self.zone).strftime("%Y-%m-%d")

    def precise(self, value: datetime) -> str:
        """`13:45:07`, for the audit timeline; the date as in `text`."""
        local = value.astimezone(self.zone)
        same_day = local.date() == self.observed_at.astimezone(self.zone).date()
        return local.strftime("%H:%M:%S" if same_day else "%Y-%m-%d %H:%M:%S")

    def in_time(self, deadline: datetime) -> bool:
        """The rule of T2: a deadline that is now has passed."""
        return deadline > self.observed_at

    def minutes_left(self, deadline: datetime) -> int:
        """Whole minutes, rounded down: never more time than there is."""
        return max(0, (deadline - self.observed_at) // _MINUTE)


def utc(value: datetime) -> str:
    """For `<time datetime>`."""
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def share(part: int, whole: int) -> int:
    """`part` of `whole` in hundredths of a percent, at most 100 %. Integers only."""
    return min(10_000, part * 10_000 // whole)


def percent(hundredths: int) -> str:
    """As an SVG length: `25.00%`."""
    return f"{hundredths // 100}.{hundredths % 100:02d}%"
