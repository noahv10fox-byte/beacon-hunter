"""Tests for scoring and findings."""

from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import analyze_periodicity
from beacon_hunter.detection.scoring import score_finding
from beacon_hunter.detection.signals import compute_signals
from tests.conftest import *  # noqa


def test_beacon_scores_high(sample_events):
    config = Config(min_score=70, allowlist=["*.google.com"])
    # Filter to the beacon group
    beacon_events = [e for e in sample_events if e.dst == "evil.example.com"]
    periodicity = analyze_periodicity(beacon_events, min_samples=5)
    signals = compute_signals(beacon_events, periodicity, config)
    finding = score_finding(beacon_events, periodicity, signals, config, finding_counter=1)
    assert finding.score >= 60
    assert finding.grade in ("A", "B", "C")
    assert finding.src_ip == "10.0.0.5"
    assert finding.dst == "evil.example.com"


def test_allowlisted_reduces_score(sample_events):
    config = Config(min_score=70, allowlist=["*.example.com"])
    beacon_events = [e for e in sample_events if e.dst == "evil.example.com"]
    periodicity = analyze_periodicity(beacon_events, min_samples=5)
    signals = compute_signals(beacon_events, periodicity, config)
    finding = score_finding(beacon_events, periodicity, signals, config, finding_counter=2)
    # allowlisted destination should drastically reduce score
    assert finding.score < 40


def test_normal_traffic_low_score(sample_events):
    config = Config(min_score=70, allowlist=["*.google.com"])
    normal_events = [e for e in sample_events if e.dst == "www.google.com"]
    periodicity = analyze_periodicity(normal_events, min_samples=5)
    signals = compute_signals(normal_events, periodicity, config)
    finding = score_finding(normal_events, periodicity, signals, config, finding_counter=3)
    assert finding.score < 50
