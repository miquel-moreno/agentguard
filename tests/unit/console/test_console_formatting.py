"""Amounts, times and lengths (TASK-043; ADR-004 §11)."""

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from agentguard.console.formatting import EXPONENTS, Clock, money, percent, share, utc

GAP = chr(0xA0)
MADRID = ZoneInfo("Europe/Madrid")
NOON = datetime(2026, 12, 13, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("minor", "code", "spanish", "english"),
    [
        (6000, "EUR", f"60,00{GAP}€", "€60.00"),
        (0, "EUR", f"0,00{GAP}€", "€0.00"),
        (1, "EUR", f"0,01{GAP}€", "€0.01"),
        (10, "EUR", f"0,10{GAP}€", "€0.10"),
        (123456789, "EUR", f"1.234.567,89{GAP}€", "€1,234,567.89"),
        (100000, "GBP", f"1.000,00{GAP}£", "£1,000.00"),
        # "$" names more than one currency.
        (6000, "USD", f"60,00{GAP}USD", f"USD{GAP}60.00"),
        # No minor unit, and three decimals.
        (6000, "JPY", f"6.000{GAP}JPY", f"JPY{GAP}6,000"),
        (6000, "KWD", f"6,000{GAP}KWD", f"KWD{GAP}6.000"),
        # Larger than a float can hold exactly.
        (2**63 - 1, "EUR", f"92.233.720.368.547.758,07{GAP}€", "€92,233,720,368,547,758.07"),
        # Unknown: no decimal point is guessed.
        (6000, "XTS", f"6.000{GAP}unidades mínimas de XTS", f"6,000{GAP}minor units of XTS"),
    ],
)
def test_an_amount(minor: int, code: str, spanish: str, english: str) -> None:
    assert money(minor, code, "es").text == spanish
    assert money(minor, code, "en").text == english


def test_the_code_is_beside_the_amount_unless_it_is_in_it() -> None:
    for language in ("es", "en"):
        assert money(1, "EUR", language).code_beside == "EUR"
        assert money(1, "USD", language).code_beside is None
        assert money(1, "XTS", language).code_beside is None


def test_every_known_currency_shows_its_code_or_symbol() -> None:
    for code, exponent in EXPONENTS.items():
        shown = money(10**exponent, code, "en")
        assert shown.text.endswith("1" if exponent == 0 else "1." + "0" * exponent)
        assert code in (shown.code_beside, shown.text.split(GAP)[0])


def test_a_negative_amount_is_an_error() -> None:
    with pytest.raises(ValueError, match="never negative"):
        money(-1, "EUR", "es")


def test_a_time_has_its_zone_and_another_day_its_date() -> None:
    clock = Clock(MADRID, NOON)
    assert clock.text(NOON) == "13:00 CET"
    assert clock.text(NOON + timedelta(days=1)) == "2026-12-14 13:00 CET"
    # The day is the zone's, not UTC's: 23:30 UTC is already tomorrow in Madrid.
    assert clock.text(NOON.replace(hour=23, minute=30)) == "2026-12-14 00:30 CET"
    summer = Clock(MADRID, datetime(2026, 7, 1, 12, 0, tzinfo=UTC))
    assert summer.text(summer.observed_at) == "14:00 CEST"
    assert clock.precise(NOON + timedelta(seconds=7)) == "13:00:07"
    assert clock.precise(NOON - timedelta(days=1)) == "2026-12-12 13:00:00"
    assert utc(NOON.astimezone(MADRID)) == "2026-12-13T12:00:00Z"


@pytest.mark.parametrize(
    ("seconds", "minutes", "in_time"),
    [
        (840, 14, True),
        (839, 13, True),
        (60, 1, True),
        (59, 0, True),
        (0, 0, False),  # T2 refuses a deadline that is now
        (-1, 0, False),
    ],
)
def test_the_time_left_is_rounded_down(seconds: int, minutes: int, in_time: bool) -> None:
    clock, deadline = Clock(MADRID, NOON), NOON + timedelta(seconds=seconds)
    assert (clock.minutes_left(deadline), clock.in_time(deadline)) == (minutes, in_time)


def test_lengths_are_whole_hundredths_and_stop_at_the_end() -> None:
    assert percent(share(5000, 20000)) == "25.00%"
    assert percent(share(1, 3)) == "33.33%"
    assert percent(share(0, 20000)) == "0.00%"
    assert percent(share(30000, 20000)) == "100.00%"
    assert percent(5) == "0.05%"
