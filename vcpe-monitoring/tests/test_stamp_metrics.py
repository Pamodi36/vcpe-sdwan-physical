"""Unit tests for the STAMP metric calculation (no network I/O)."""
from __future__ import annotations

import random

import pytest

from app.clock_sync import ClockStatus
from app.stamp import (
    _calculate_stamp_result,
    _Reply,
    decode_error_estimate,
    encode_error_estimate,
)

UNSYNCED = ClockStatus(False, None)


def simulate_train(
    count: int,
    *,
    forward_drop: set[int] = frozenset(),
    reverse_drop: set[int] = frozenset(),
    forward_ms: float = 5.0,
    reverse_ms: float = 7.0,
    clock_offset_ms: float = 0.0,
    remote_synced: bool = False,
    remote_error_s: float | None = None,
    spacing_s: float = 0.01,
) -> dict[int, _Reply]:
    """Replies produced by a stateful RFC 8762 reflector for one test train.

    ``clock_offset_ms`` is how far the reflector clock is ahead of the sender clock.
    """
    replies: dict[int, _Reply] = {}
    reflector_seq = 0
    for seq in range(count):
        if seq in forward_drop:
            continue
        t1 = 1_000.0 + seq * spacing_s
        t2 = t1 + forward_ms / 1000.0 + clock_offset_ms / 1000.0
        t3 = t2 + 0.0001
        t4 = t3 - clock_offset_ms / 1000.0 + reverse_ms / 1000.0
        this_reflector_seq = reflector_seq
        reflector_seq += 1
        if seq in reverse_drop:
            continue
        replies[seq] = _Reply(seq, this_reflector_seq, t1, t2, t3, t4, remote_synced, remote_error_s)
    return replies


def test_trailing_loss_is_reported_in_loss_percent():
    # Regression: the link dies after probe 59. The old code reported loss_percent=0.0
    # because it only counted directional "interior" gaps.
    replies = simulate_train(100, forward_drop=set(range(60, 100)))
    result = _calculate_stamp_result(100, replies, UNSYNCED)
    assert result.loss_percent == pytest.approx(40.0)
    assert result.round_trip_loss_percent == pytest.approx(40.0)
    # The tail cannot be split by direction: it is reported as unattributed.
    assert result.forward_loss_percent == 0.0
    assert result.reverse_loss_percent == 0.0
    assert result.unattributed_loss_count == 40


def test_leading_forward_loss_is_attributed():
    replies = simulate_train(100, forward_drop=set(range(5)))
    result = _calculate_stamp_result(100, replies, UNSYNCED)
    assert result.loss_percent == pytest.approx(5.0)
    assert result.forward_loss_percent == pytest.approx(5.0)
    assert result.reverse_loss_percent == 0.0
    assert result.unattributed_loss_count == 0


def test_leading_reverse_loss_is_attributed():
    replies = simulate_train(100, reverse_drop=set(range(5)))
    result = _calculate_stamp_result(100, replies, UNSYNCED)
    assert result.loss_percent == pytest.approx(5.0)
    assert result.forward_loss_percent == 0.0
    assert result.reverse_loss_percent == pytest.approx(5.0)
    assert result.unattributed_loss_count == 0


@pytest.mark.parametrize("seed", range(25))
def test_random_loss_patterns(seed: int):
    rng = random.Random(seed)
    count = rng.randint(10, 400)
    forward_drop = {seq for seq in range(count) if rng.random() < 0.1}
    reverse_drop = {seq for seq in range(count) if rng.random() < 0.1 and seq not in forward_drop}
    replies = simulate_train(count, forward_drop=forward_drop, reverse_drop=reverse_drop)
    result = _calculate_stamp_result(count, replies, UNSYNCED)

    true_lost = len(forward_drop) + len(reverse_drop)
    assert result.received == count - true_lost
    assert result.loss_percent == pytest.approx(round(100.0 * true_lost / count, 4))

    if not replies:
        assert result.forward_loss_percent is None
        return
    forward_lost = round(result.forward_loss_percent * count / 100.0)
    reverse_lost = round(result.reverse_loss_percent * count / 100.0)
    # Directional values are lower bounds and account for every lost packet.
    assert forward_lost <= len(forward_drop)
    assert reverse_lost <= len(reverse_drop)
    assert forward_lost + reverse_lost + result.unattributed_loss_count == true_lost
    last_seq = count - 1
    if last_seq not in forward_drop and last_seq not in reverse_drop:
        assert forward_lost == len(forward_drop)
        assert reverse_lost == len(reverse_drop)
        assert result.unattributed_loss_count == 0


def test_stale_reflector_session_disables_directional_loss_only():
    # The reflector counter did not start at 0 (UDP source port reused within the
    # session idle time): directional split is impossible, round-trip loss is exact.
    replies = simulate_train(10, forward_drop={9})
    for reply in replies.values():
        reply.reflector_seq += 500
    result = _calculate_stamp_result(10, replies, UNSYNCED)
    assert result.loss_percent == pytest.approx(10.0)
    assert result.forward_loss_percent is None
    assert result.reverse_loss_percent is None


def test_no_replies():
    result = _calculate_stamp_result(20, {}, UNSYNCED)
    assert result.loss_percent == 100.0
    assert result.latency_ms is None
    assert result.jitter_ms is None
    assert result.error == "no STAMP replies received"


def test_latency_basis_does_not_depend_on_clock_sync():
    # Regression: latency_ms used to be the one-way delay when clocks were in sync and
    # the RTT otherwise, so the same SLO threshold meant different things.
    replies_synced = simulate_train(50, remote_synced=True, remote_error_s=0.00005)
    replies_unsynced = simulate_train(50)
    synced = _calculate_stamp_result(50, replies_synced, ClockStatus(True, 0.00005))
    unsynced = _calculate_stamp_result(50, replies_unsynced, UNSYNCED)
    assert synced.one_way_valid is True
    assert unsynced.one_way_valid is False
    assert synced.latency_ms == pytest.approx(12.0, abs=0.01)  # 5 ms + 7 ms RTT
    assert synced.latency_ms == unsynced.latency_ms
    assert synced.jitter_ms == unsynced.jitter_ms


def test_half_rtt_basis():
    replies = simulate_train(50)
    result = _calculate_stamp_result(50, replies, UNSYNCED, latency_basis="half_rtt")
    assert result.latency_ms == pytest.approx(6.0, abs=0.01)
    assert result.rtt_ms == pytest.approx(12.0, abs=0.01)


def test_one_way_delays_with_good_clocks():
    replies = simulate_train(50, remote_synced=True, remote_error_s=0.0001)
    result = _calculate_stamp_result(50, replies, ClockStatus(True, 0.0001))
    assert result.one_way_valid is True
    assert result.forward_delay_ms == pytest.approx(5.0, abs=0.01)
    assert result.reverse_delay_ms == pytest.approx(7.0, abs=0.01)
    assert result.clock_error_ms == pytest.approx(0.2)
    assert result.clock_synchronized is True


def test_one_way_delays_rejected_when_clock_error_too_large():
    # chrony "Normal" over Internet NTP: synchronized, but with a 5 ms error bound.
    replies = simulate_train(50, remote_synced=True, remote_error_s=0.005)
    result = _calculate_stamp_result(50, replies, ClockStatus(True, 0.005), max_one_way_error_ms=1.0)
    assert result.one_way_valid is False
    assert result.forward_delay_ms is None
    assert result.reverse_delay_ms is None
    assert result.latency_ms == pytest.approx(12.0, abs=0.01)


def test_one_way_delays_rejected_on_contradictory_negative_delay():
    # Both ends claim 0.1 ms error, but the reflector clock is 8 ms behind.
    replies = simulate_train(
        50, clock_offset_ms=-8.0, remote_synced=True, remote_error_s=0.0001
    )
    result = _calculate_stamp_result(50, replies, ClockStatus(True, 0.0001))
    assert result.one_way_valid is False
    assert result.forward_delay_ms is None
    # The RTT is immune to the offset.
    assert result.rtt_ms == pytest.approx(12.0, abs=0.01)


def test_rtt_statistics():
    replies = simulate_train(100)
    # Make one probe slow: +50 ms on the reverse path.
    replies[42].t4 += 0.050
    result = _calculate_stamp_result(100, replies, UNSYNCED)
    assert result.rtt_min_ms == pytest.approx(12.0, abs=0.01)
    assert result.rtt_max_ms == pytest.approx(62.0, abs=0.01)
    assert result.rtt_p95_ms == pytest.approx(12.0, abs=0.01)
    assert result.rtt_ms == pytest.approx(12.5, abs=0.01)


@pytest.mark.parametrize("error_s", [1e-9, 1e-6, 0.0005, 0.0123, 1.0, 30.0])
def test_error_estimate_round_trip(error_s: float):
    encoded = encode_error_estimate(error_s, True)
    synchronized, decoded = decode_error_estimate(encoded)
    assert synchronized is True
    assert decoded >= error_s
    # Quantization: < 1 % relative error, or one 2^-32 s step at scale 0.
    assert decoded <= max(error_s * 1.01, error_s + 2.0 ** -32)


def test_error_estimate_unknown_uses_configured_default_and_s_bit():
    encoded = encode_error_estimate(None, False, default_scale=10, default_multiplier=4)
    assert encoded == (10 << 8) | 4
    synchronized, decoded = decode_error_estimate(encoded)
    assert synchronized is False
    assert decoded == pytest.approx(4 * 2.0 ** -22)
