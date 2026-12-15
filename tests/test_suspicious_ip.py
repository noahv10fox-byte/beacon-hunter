"""Tests for the suspicious_ip signal."""

from datetime import datetime, timedelta, timezone

from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import analyze_periodicity
from beacon_hunter.detection.signals import compute_signals
from beacon_hunter.ingest.base import Event

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _events(dst, n=10, ts_step=60):
    return [
        Event(
            ts=BASE + timedelta(seconds=ts_step * i),
            src_ip="10.0.0.5",
            dst=dst,
            dst_port=443,
            bytes_sent=120,
            bytes_received=80,
        )
        for i in range(n)
    ]


def test_public_ip_scores_high():
    events = _events("8.8.8.8")
    p = analyze_periodicity(events, min_samples=5)
    ss = compute_signals(events, p, Config(), None)
    sig = next(s for s in ss.signals if s.name == "suspicious_ip")
    assert sig.applicable is True
    assert sig.score > 0.0


def test_private_ip_is_inapplicable_score_zero():
    events = _events("192.168.1.10")
    p = analyze_periodicity(events, min_samples=5)
    ss = compute_signals(events, p, Config(), None)
    sig = next(s for s in ss.signals if s.name == "suspicious_ip")
    assert sig.applicable is True
    assert sig.score == 0.0


def test_hostname_is_inapplicable():
    events = _events("evil-c2.example.com")
    p = analyze_periodicity(events, min_samples=5)
    ss = compute_signals(events, p, Config(), None)
    sig = next(s for s in ss.signals if s.name == "suspicious_ip")
    assert sig.applicable is False
    assert sig.score == 0.0


def test_empty_traffic_does_not_crash():
    p = analyze_periodicity([], min_samples=5)
    ss = compute_signals([], p, Config(), None)
    assert ss.signals == []


def test_two_packets_still_evaluates_ip():
    events = _events("8.8.8.8", n=2)
    p = analyze_periodicity(events, min_samples=5)
    ss = compute_signals(events, p, Config(), None)
    sig = next(s for s in ss.signals if s.name == "suspicious_ip")
    assert sig.applicable is True
    assert sig.score > 0.0


def test_equal_timestamps_do_not_crash():
    events = [Event(ts=BASE, src_ip="10.0.0.5", dst="8.8.8.8", dst_port=443) for _ in range(5)]
    p = analyze_periodicity(events, min_samples=5)
    ss = compute_signals(events, p, Config(), None)
    sig = next(s for s in ss.signals if s.name == "suspicious_ip")
    assert sig.applicable is True


def test_single_destination_works():
    events = _events("8.8.8.8", n=6)
    p = analyze_periodicity(events, min_samples=5)
    ss = compute_signals(events, p, Config(), None)
    sig = next(s for s in ss.signals if s.name == "suspicious_ip")
    assert sig.applicable is True
    assert sig.score > 0.0


def test_roundtrip_preserves_applicable():
    from beacon_hunter.detection.scoring import Finding, score_finding

    events = _events("8.8.8.8")
    p = analyze_periodicity(events, min_samples=5)
    ss = compute_signals(events, p, Config(), None)
    f = score_finding(events, p, ss, Config())
    d = f.to_dict()
    restored = Finding.from_dict(d)
    sig = next(s for s in restored.signals.signals if s.name == "suspicious_ip")
    orig = next(s for s in f.signals.signals if s.name == "suspicious_ip")
    assert sig.applicable == orig.applicable
    assert sig.score == orig.score
