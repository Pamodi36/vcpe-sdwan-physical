from __future__ import annotations

from app.models import AdaptivePolicy, MetricSample, PassiveSnapshot, SLOPolicy
from app.rule_engine import RuleEngine

ENGINE = RuleEngine()
POLICY = AdaptivePolicy()


def _decide(passive=None, sample=None, slo=None, **kwargs):
    return ENGINE.decide(
        passive=passive or PassiveSnapshot(),
        last_sample=sample,
        slo=slo or SLOPolicy(),
        policy=kwargs.pop("policy", POLICY),
        seconds_since_compliance=kwargs.pop("seconds_since_compliance", None),
        seconds_since_bandwidth=kwargs.pop("seconds_since_bandwidth", None),
        iperf_requested=kwargs.pop("iperf_requested", False),
    )


def test_retransmissions_on_tiny_sample_do_not_trigger_critical():
    # 1 retransmission out of 10 data segments = 10 %: noise, not a path problem.
    passive = PassiveSnapshot(tcp_packets=20, tcp_data_segments=10, retransmissions=1, retransmission_percent=10.0)
    assert _decide(passive=passive).state == "LOW_TRAFFIC"


def test_retransmissions_on_large_sample_trigger_critical():
    passive = PassiveSnapshot(tcp_packets=5000, tcp_data_segments=2500, retransmissions=100, retransmission_percent=4.0)
    assert _decide(passive=passive).state == "CRITICAL"


def test_loss_violation_triggers_verification_window():
    sample = MetricSample(latency_ms=10.0, loss_percent=40.0)
    decision = _decide(sample=sample, slo=SLOPolicy(max_loss_percent=1.0))
    assert decision.state == "CRITICAL"
    assert decision.probe_count == POLICY.compliance_probe_count


def test_near_threshold_is_warning():
    sample = MetricSample(latency_ms=85.0, loss_percent=0.0)
    passive = PassiveSnapshot(tcp_packets=1000)
    assert _decide(passive=passive, sample=sample, slo=SLOPolicy(max_latency_ms=100.0)).state == "WARNING"


def test_stable_when_sample_sufficient_and_far_from_threshold():
    sample = MetricSample(latency_ms=10.0, loss_percent=0.0)
    passive = PassiveSnapshot(tcp_packets=1000)
    assert _decide(passive=passive, sample=sample, slo=SLOPolicy(max_latency_ms=100.0)).state == "STABLE"


def test_zero_loss_slo_does_not_keep_healthy_path_in_warning():
    # Regression: "0 >= 0.8 * 0" made every sample "near threshold" with max_loss 0.
    sample = MetricSample(latency_ms=10.0, loss_percent=0.0)
    passive = PassiveSnapshot(tcp_packets=1000)
    assert _decide(passive=passive, sample=sample, slo=SLOPolicy(max_loss_percent=0.0)).state != "WARNING"
