"""Tests for the request_uniformity signal."""

from datetime import datetime, timedelta, timezone

from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import analyze_periodicity
from beacon_hunter.detection.signals import compute_signals
from beacon_hunter.ingest.base import Event

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _series(method=None, status=None, sent=120, recv=80, n=10, varied=False):
    events = []
    for i in range(n):
        events.append(
            Event(
                ts=BASE + timedelta(seconds=60 * i),
                src_ip="10.0.0.5",
                dst="svc.example.com",
                dst_port=443,
                bytes_sent=sent if not varied else sent + i * 50,
                bytes_received=recv if not varied else recv + i * 30,
                user_agent="python-requests/2.31",
                method=method if not varied else ("POST" if i % 2 == 0 else "GET"),
                status_code=status if not varied else (200 if i % 2 == 0 else 204),
            )
        )
    return events


def test_uniform_http_beacon_scores_100():
    events = _series(method="POST", status=200)
    p = analyze_periodicity(events, min_samples=5)
    ss = compute_signals(events, p, Config(), None)
    sig = next(s for s in ss.signals if s.name == "request_uniformity")
    assert sig.applicable is True
    assert sig.score == 100.0


def test_varied_methods_and_statuses_lower_score():
    events = _series(method="POST", status=200, varied=True)
    p = analyze_periodicity(events, min_samples=5)
    ss = compute_signals(events, p, Config(), None)
    sig = next(s for s in ss.signals if s.name == "request_uniformity")
    assert sig.applicable is True
    assert sig.score < 40.0


def test_no_http_context_is_inapplicable():
    events = _series(method=None, status=None)
    # remove method/status by rebuilding without them
    events = [
        Event(
            ts=e.ts,
            src_ip=e.src_ip,
            dst=e.dst,
            dst_port=e.dst_port,
            bytes_sent=e.bytes_sent,
            bytes_received=e.bytes_received,
        )
        for e in events
    ]
    p = analyze_periodicity(events, min_samples=5)
    ss = compute_signals(events, p, Config(), None)
    sig = next(s for s in ss.signals if s.name == "request_uniformity")
    assert sig.applicable is False


def test_uniformity_survives_roundtrip():
    from beacon_hunter.detection.scoring import Finding, score_finding

    events = _series(method="POST", status=200)
    p = analyze_periodicity(events, min_samples=5)
    ss = compute_signals(events, p, Config(), None)
    f = score_finding(events, p, ss, Config())
    d = f.to_dict()
    restored = Finding.from_dict(d)
    names = [s.name for s in restored.signals.signals]
    assert "request_uniformity" in names
