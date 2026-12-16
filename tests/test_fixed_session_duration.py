from datetime import datetime, timedelta, timezone

from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import PeriodicityResult
from beacon_hunter.detection.signals import SignalSet, compute_signals
from beacon_hunter.ingest.base import Event


def _events(offsets):
    base = datetime(2026, 1, 5, 3, tzinfo=timezone.utc)
    return [
        Event(
            ts=base + timedelta(seconds=o),
            src_ip="10.0.0.1",
            dst="c2.example",
            dst_port=443,
            proto="tcp",
        )
        for o in offsets
    ]


def test_fixed_session_duration_signal_present():
    events = _events([i * 60 for i in range(10)])
    periodicity = PeriodicityResult(sample_count=len(events))
    signals = compute_signals(events, periodicity, Config(), baseline=None)
    assert isinstance(signals, SignalSet)
    names = [s.name for s in signals.signals]
    assert "fixed_session_duration" in names
