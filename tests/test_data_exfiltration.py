"""Tests for the data_exfiltration signal."""

from datetime import datetime, timedelta, timezone

from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import analyze_periodicity
from beacon_hunter.detection.scoring import Finding, score_finding
from beacon_hunter.detection.signals import compute_signals
from beacon_hunter.ingest.base import Event

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _events(sent, received, n=6, dst="10.0.0.9"):
    return [
        Event(
            ts=BASE + timedelta(seconds=60 * i),
            src_ip="10.0.0.5",
            dst=dst,
            dst_port=443,
            bytes_sent=sent,
            bytes_received=received,
        )
        for i in range(n)
    ]


def _signal(events):
    p = analyze_periodicity(events, min_samples=5)
    ss = compute_signals(events, p, Config(), None)
    return next(s for s in ss.signals if s.name == "data_exfiltration")


def test_one_way_upload_scores_highest():
    sig = _signal(_events(1000, 0))
    assert sig.applicable is True
    assert sig.score == 90.0
    assert sig.evidence == "sent 6000 bytes, received 0 (one-way upload)"


def test_ratio_ten_is_heavy_upload():
    sig = _signal(_events(1000, 100))
    assert sig.applicable is True
    assert sig.score == 80.0
    assert sig.evidence == "sent/received ratio 10.0 (heavy upload)"


def test_ratio_five_is_moderate_upload():
    sig = _signal(_events(500, 100))
    assert sig.applicable is True
    assert sig.score == 50.0
    assert sig.evidence == "sent/received ratio 5.0"


def test_ratio_below_five_is_balanced():
    sig = _signal(_events(400, 100))
    assert sig.applicable is False
    assert sig.score == 0.0
    assert sig.evidence == "sent/received ratio 4.0 (balanced)"


def test_download_only_is_neutral():
    sig = _signal(_events(0, 500))
    assert sig.applicable is False
    assert sig.score == 0.0
    assert sig.evidence == "sent/received ratio 0.0 (balanced)"


def test_missing_byte_counters_are_not_evaluated():
    sig = _signal(_events(0, 0))
    assert sig.applicable is False
    assert sig.score == 0.0
    assert sig.evidence == "no byte counters"


def test_roundtrip_preserves_signal():
    events = _events(1000, 0)
    p = analyze_periodicity(events, min_samples=5)
    ss = compute_signals(events, p, Config(), None)
    finding = score_finding(events, p, ss, Config())
    restored = Finding.from_dict(finding.to_dict())
    sig = next(s for s in restored.signals.signals if s.name == "data_exfiltration")
    orig = next(s for s in finding.signals.signals if s.name == "data_exfiltration")
    assert sig.applicable == orig.applicable
    assert sig.score == orig.score
    assert sig.evidence == orig.evidence
