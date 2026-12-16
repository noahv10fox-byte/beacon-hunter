"""Baseline files are operator-supplied input: malformed values must not crash."""

from __future__ import annotations

import json

import pytest

from beacon_hunter.baseline.baseline import Baseline, build_baseline
from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import PeriodicityResult
from beacon_hunter.detection.signals import compute_signals
from beacon_hunter.ingest.base import Event, parse_ts


def test_load_coerces_hostile_values(tmp_path):
    payload = {
        "known_destinations": "evil.example",  # string instead of list
        "known_user_agents": [1, None, "SomeUA"],
        "typical_intervals": {"x.example": "abc", "y.example": float("nan"), "z.example": 12},
        "typical_volume": {"x.example": "inf", "y.example": 100},
        "src_known_dsts": {"10.0.0.1": "a.example", "bad": 5},
        "window_days": "7",
        "learned_at": "not-a-date",
    }
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    b = Baseline.load(str(path))
    assert "evil.example" in b.known_destinations
    assert "someua" in b.known_user_agents
    assert b.typical_interval_for("z.example") == 12
    assert b.typical_interval_for("x.example") is None
    assert b.typical_interval_for("y.example") is None
    assert b.typical_volume_for("x.example") is None
    assert b.typical_volume_for("y.example") == 100
    assert b.is_known_for_source("10.0.0.1", "a.example") is True
    assert b.window_days == 7
    assert b.learned_at is None


def test_load_rejects_non_object(tmp_path):
    path = tmp_path / "baseline.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ValueError):
        Baseline.load(str(path))


def test_signals_survive_saved_and_reloaded_baseline(tmp_path):
    start = parse_ts("2026-01-01T00:00:00Z")
    events = [
        Event(
            ts=start.replace(minute=0) if False else start,
            src_ip="10.0.0.1",
            dst="1.1.1.1",
            dst_port=443,
        )
    ]
    b = build_baseline(events)
    path = tmp_path / "b.json"
    b.save(str(path))
    loaded = Baseline.load(str(path))
    periodicity = PeriodicityResult(
        sample_count=6,
        mean_interval=60.0,
        std_interval=1.0,
        cv=0.02,
        dominant_period=60.0,
        jitter_ratio=0.9,
        is_periodic=True,
        is_jittered=False,
    )
    ss = compute_signals(events, periodicity, Config(), loaded)
    assert {s.name for s in ss.signals} >= {"periodicity", "destination_novelty"}
