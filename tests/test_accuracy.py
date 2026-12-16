"""Detection-quality gate on a labelled synthetic dataset.

This is a regression guard for the scoring model: it asserts that default
settings catch fixed and jittered beacons while leaving random traffic and
allowlisted periodic traffic alone. Numbers are deterministic (fixed seeds), so
a scoring change that hurts recall or precision fails here first.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from beacon_hunter.cli import _analyze_groups
from beacon_hunter.config import Config
from beacon_hunter.ingest.base import Event, normalize_events

BASE = datetime(2026, 1, 5, tzinfo=timezone.utc)


def _series(
    src: str, dst: str, offsets: list[float], port: int = 443, sent: int = 120, recv: int = 80
):
    return [
        Event(
            ts=BASE + timedelta(seconds=offset),
            src_ip=src,
            dst=dst,
            dst_port=port,
            proto="tcp",
            bytes_sent=sent,
            bytes_received=recv,
            user_agent="Mozilla/5.0",
        )
        for offset in offsets
    ]


def _fixed(src, dst, n=25, interval=60.0):
    return _series(src, dst, [i * interval for i in range(n)])


def _jittered(src, dst, n=25, interval=60.0, jitter=0.2, seed=0):
    rng = random.Random(seed)
    t = 0.0
    offsets = []
    for _ in range(n):
        t += interval * (1 + rng.uniform(-jitter, jitter))
        offsets.append(t)
    return _series(src, dst, offsets)


def _noise(src, n=30, seed=0):
    rng = random.Random(seed)
    t = 0.0
    offsets = []
    for _ in range(n):
        t += rng.randint(10, 900)
        offsets.append(t)
    return _series(src, f"noise-{seed}.example", offsets, sent=9000, recv=120000)


def _evaluate(config: Config):
    beacons = []
    for i in range(8):
        beacons.extend(_fixed(f"10.1.0.{i}", f"c2-fixed-{i}.example", interval=60 + i * 30))
    for i in range(6):
        beacons.extend(_jittered(f"10.2.0.{i}", f"c2-jitter-{i}.example", interval=90, seed=i))
    noise = [e for i in range(10) for e in _noise(f"10.3.0.{i}", seed=i)]
    allowlisted = [
        *_series("10.4.0.1", "updates.corp.example", [i * 300.0 for i in range(25)]),
        *_series("10.4.0.2", "ntp.corp.example", [i * 64.0 for i in range(25)]),
    ]

    events = normalize_events(beacons + noise + allowlisted)
    findings = _analyze_groups(events, config, baseline=None)

    beacon_dsts = {e.dst for e in beacons}
    noise_dsts = {e.dst for e in noise}
    flagged = {f.dst for f in findings if f.score >= config.min_score}
    allow_dsts = {"updates.corp.example", "ntp.corp.example"}

    tp = len(beacon_dsts & flagged)
    fn = len(beacon_dsts - flagged)
    fp = len(noise_dsts & flagged)
    tn = len(noise_dsts - flagged)
    allow_fp = len(allow_dsts & flagged)
    return tp, fn, fp, tn, allow_fp, findings


def test_default_detection_recall_and_precision():
    cfg = Config(allowlist=["*.corp.example"])
    tp, fn, fp, tn, allow_fp, findings = _evaluate(cfg)
    detail = f"tp={tp} fn={fn} fp={fp} tn={tn} allow_fp={allow_fp} findings={len(findings)}"
    assert tp >= 12, detail  # >= 85% of the 14 beacons
    assert fn <= 2, detail
    assert fp == 0, detail
    assert allow_fp == 0, detail


def test_high_confidence_needs_strong_evidence():
    cfg = Config(allowlist=["*.corp.example"])
    _, _, _, _, _, findings = _evaluate(cfg)
    high = [f for f in findings if f.confidence == "high"]
    # Random traffic never reaches high confidence, and beacons do.
    assert all(f.dst.startswith("c2-") for f in high)
    assert high, "expected at least one high-confidence beacon"
