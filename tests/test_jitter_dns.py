from datetime import datetime, timedelta, timezone

from beacon_hunter.config import Config
from beacon_hunter.detection.dns_beacon import _base_domain, _shannon_entropy, analyze_dns_events
from beacon_hunter.detection.periodicity import analyze_periodicity
from beacon_hunter.detection.scoring import score_finding
from beacon_hunter.detection.signals import compute_signals
from beacon_hunter.ingest.base import Event


def _make_jitter_events(interval=60, n=20, jitter=10):
    import random

    random.seed(42)
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = []
    t = 0.0
    for _ in range(n):
        t += interval + random.uniform(-jitter, jitter)
        ts = base + timedelta(seconds=t)
        events.append(
            Event(
                ts=ts,
                src_ip="10.0.0.7",
                dst="jitter-c2.example.com",
                dst_port=443,
                proto="tcp",
                bytes_sent=120,
                bytes_received=80,
                user_agent="python-requests/2.31",
            )
        )
    return events


def test_jittered_beacon_detected():
    events = _make_jitter_events(interval=60, n=20, jitter=12)
    result = analyze_periodicity(
        events, min_samples=5, cv_threshold=0.20, jitter_tolerance=0.25, jitter_min_ratio=0.7
    )
    # Should be detected as jittered (or periodic) even though intervals vary
    assert result.is_jittered or result.is_periodic
    assert result.jitter_ratio > 0.5
    assert result.mean_interval > 50


def test_high_jitter_not_strict_periodic_but_may_be_jittered():
    events = _make_jitter_events(interval=60, n=25, jitter=20)
    result = analyze_periodicity(
        events, min_samples=5, cv_threshold=0.10, jitter_tolerance=0.35, jitter_min_ratio=0.7
    )
    # strict periodic should be false with tight CV
    assert result.is_periodic is False
    # but jitter-tolerant may catch it with loose tolerance
    assert result.jitter_ratio >= 0.5


def test_jitter_scores_above_threshold():
    events = _make_jitter_events(interval=60, n=20, jitter=10)
    config = Config(min_samples=5, min_score=60, jitter_tolerance=0.25)
    periodicity = analyze_periodicity(
        events, min_samples=5, cv_threshold=0.20, jitter_tolerance=0.25, jitter_min_ratio=0.7
    )
    signals = compute_signals(events, periodicity, config, baseline=None)
    finding = score_finding(events, periodicity, signals, config, finding_counter=0)
    assert finding.score >= 60
    assert finding.confidence in ("medium", "high", "low")


def test_ioc_boosts_confidence():
    events = _make_jitter_events(interval=60, n=12, jitter=2)
    config = Config(min_samples=5, ioc_domains=["*.example.com"])
    periodicity = analyze_periodicity(events, min_samples=5)
    signals = compute_signals(events, periodicity, config, baseline=None)
    finding = score_finding(events, periodicity, signals, config, finding_counter=0)
    assert finding.confidence == "high"
    assert any(s.name == "ioc_match" and s.score == 100 for s in signals.signals)


def test_new_destination_for_source_signal():
    from beacon_hunter.baseline.baseline import Baseline

    events = _make_jitter_events(interval=60, n=10, jitter=1)
    # Baseline knows other dests for this source, but not this one
    baseline = Baseline()
    baseline.src_known_dsts["10.0.0.7"] = {"google.com", "github.com"}
    baseline.known_destinations = {"google.com", "github.com"}
    config = Config(min_samples=5)
    periodicity = analyze_periodicity(events, min_samples=5)
    signals = compute_signals(events, periodicity, config, baseline=baseline)
    novelty = [s for s in signals.signals if s.name == "destination_novelty"][0]
    assert novelty.score == 90.0
    assert "NEW destination for this source" in novelty.evidence


def test_dns_entropy_and_base_domain():
    assert _base_domain("a.b.c.evil.com") == "evil.com"
    assert _base_domain("evil.com") == "evil.com"
    assert _base_domain("a.example.co.uk") == "example.co.uk"
    assert _base_domain("b.example.co.uk") == "example.co.uk"
    assert _base_domain("a.other.co.uk") == "other.co.uk"
    assert _base_domain("a.example.com.au") == "example.com.au"
    assert _base_domain("b.other.com.au") == "other.com.au"
    assert _base_domain("beacon.customer.pages.dev") == "customer.pages.dev"
    assert _shannon_entropy("aaaaaa") < _shannon_entropy("aZ3kQ9xP2m")


def test_dns_beaconing_detected():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = []
    for i in range(20):
        sub = f"{'x' * 20}{i:04d}randombits{i}"
        events.append(
            Event(
                ts=base + timedelta(seconds=i * 60),
                src_ip="10.0.0.9",
                dst=f"{sub}.evil-dga.com",
                dst_port=53,
                proto="udp",
                bytes_sent=60,
                bytes_received=120,
            )
        )
    config = Config(min_samples=5)
    findings = analyze_dns_events(events, config)
    assert len(findings) >= 1
    f = findings[0]
    assert f.base_domain == "evil-dga.com"
    assert f.score >= 60
    names = {s["name"] for s in f.signals}
    assert "periodic_dns" in names
    assert "many_unique_subdomains" in names
