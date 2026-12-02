from __future__ import annotations

import asyncio

import pytest

from app.clock_sync import ClockSyncChecker, configured_error_bound_s, parse_chrony_tracking
from app.settings import Settings

SYNCED_LAN = """\
Reference ID    : C0A80101 (192.168.1.1)
Stratum         : 3
Ref time (UTC)  : Mon Nov 30 01:00:00 2026
System time     : 0.000012000 seconds slow of NTP time
Last offset     : -0.000000123 seconds
RMS offset      : 0.000012345 seconds
Frequency       : 1.234 ppm fast
Residual freq   : -0.001 ppm
Skew            : 0.012 ppm
Root delay      : 0.000400000 seconds
Root dispersion : 0.000088000 seconds
Update interval : 64.2 seconds
Leap status     : Normal
"""

NOT_SYNCED = """\
Reference ID    : 00000000 ()
Stratum         : 0
System time     : 0.000000000 seconds fast of NTP time
Root delay      : 1.000000000 seconds
Root dispersion : 1.000000000 seconds
Leap status     : Not synchronised
"""


def test_parse_synchronized_tracking_error_bound():
    status = parse_chrony_tracking(SYNCED_LAN)
    assert status.synchronized is True
    # |offset| + root dispersion + root delay / 2
    assert status.error_bound_s == pytest.approx(0.000012 + 0.000088 + 0.0002)


def test_parse_not_synchronised():
    status = parse_chrony_tracking(NOT_SYNCED)
    assert status.synchronized is False
    assert status.error_bound_s is None


def test_parse_synchronized_without_numbers_has_unknown_bound():
    status = parse_chrony_tracking("Leap status     : Normal\n")
    assert status.synchronized is True
    assert status.error_bound_s is None


def test_assume_synced_uses_configured_error():
    settings = Settings(stamp_assume_clock_synced=True, stamp_error_scale=12, stamp_error_multiplier=200)
    checker = ClockSyncChecker(settings)
    status = asyncio.run(checker.status())
    assert status.synchronized is True
    assert status.error_bound_s == pytest.approx(configured_error_bound_s(settings))
    assert checker.cached is True


def test_check_disabled_is_not_synchronized():
    checker = ClockSyncChecker(Settings(stamp_clock_sync_check=False))
    assert asyncio.run(checker.synchronized()) is False
    assert checker.cached_status.error_bound_s is None
