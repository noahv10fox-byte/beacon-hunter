"""Built-in self-test: validates the detection pipeline with synthetic scenarios.

Used by `beacon-hunter selftest` to confirm an installation works end-to-end
without needing any external telemetry files.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from typing import Dict, List

from beacon_hunter.config import Config
from beacon_hunter.detection.dns_beacon import analyze_dns_events
from beacon_hunter.detection.periodicity import analyze_periodicity
from beacon_hunter.detection.scoring import score_finding
from beacon_hunter.detection.signals import compute_signals
from beacon_hunter.ingest.base import Event

_BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _beacon(
    dst: str, n: int, interval: float, jitter: float, src: str = "10.0.0.5", seed: int = 1
) -> List[Event]:
    rng = random.Random(seed)  # nosec
    t = 0.0
    events = []
    for _ in range(n):
        t += interval + (rng.uniform(-jitter, jitter) if jitter else 0.0)
        events.append(
            Event(
                ts=_BASE + timedelta(seconds=t),
                src_ip=src,
                dst=dst,
                dst_port=443,
                proto="tcp",
                bytes_sent=120,
                bytes_received=80,
                user_agent="python-requests/2.31",
            )
        )
    return events


def _score(events: List[Event], cfg: Config, jitter_tolerance: float = 0.20):
    p = analyze_periodicity(events, min_samples=5, jitter_tolerance=jitter_tolerance)
    sig = compute_signals(events, p, cfg, baseline=None)
    return p, score_finding(events, p, sig, cfg, finding_counter=0)


def run_selftest() -> List[Dict]:
    """Return a list of {name, ok, detail} scenario results."""
    results: List[Dict] = []
    cfg = Config()

    # 1. Fixed-interval beacon should be detected as periodic with a high score.
    p, f = _score(_beacon("evil-fixed.example", 20, 60, 0), cfg)
    results.append(
        {
            "name": "fixed-period beacon detected",
            "ok": p.is_periodic and f.score >= 70,
            "detail": f"score={f.score:.1f}, cv={p.cv:.3f}",
        }
    )

    # 2. Jittered beacon (±15s on 60s) should still be recognized as periodic.
    p, f = _score(_beacon("evil-jitter.example", 25, 60, 15, seed=2), cfg, jitter_tolerance=0.30)
    results.append(
        {
            "name": "jittered beacon recognized",
            "ok": p.is_any_periodic,
            "detail": f"jitter_ratio={p.jitter_ratio:.2f}, cv={p.cv:.3f}",
        }
    )

    # 3. Random noise should not be classified as periodic.
    p, _ = _score(_beacon("bench-noise.example", 15, 120, 110, seed=3), cfg)
    results.append(
        {"name": "random noise not periodic", "ok": not p.is_periodic, "detail": f"cv={p.cv:.3f}"}
    )

    # 4. Allowlist should dampen an otherwise periodic destination.
    cfg_allow = Config(allowlist=["*.example"])
    _, f_allow = _score(_beacon("evil-fixed.example", 20, 60, 0), cfg_allow)
    results.append(
        {
            "name": "allowlist dampens score",
            "ok": f_allow.score < 40,
            "detail": f"score={f_allow.score:.1f}",
        }
    )

    # 5. DNS DGA-like beacon should be detected.
    rng = random.Random(4)  # nosec
    dns_events = []
    for i in range(20):
        sub = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(30))
        dns_events.append(
            Event(
                ts=_BASE + timedelta(seconds=i * 60),
                src_ip="10.0.0.9",
                dst=f"{sub}.evil-dga.example",
                dst_port=53,
                proto="udp",
                bytes_sent=60,
                bytes_received=120,
            )
        )
    dns_findings = analyze_dns_events(dns_events, cfg)
    top = dns_findings[0].score if dns_findings else 0.0
    results.append(
        {
            "name": "DNS DGA detected",
            "ok": bool(dns_findings) and top >= 60,
            "detail": f"findings={len(dns_findings)}, top_score={top:.1f}",
        }
    )

    # 6. Ingest round-trip: CSV text -> events (validates I/O without a real log).
    try:
        import tempfile

        from beacon_hunter.ingest.csv_ingest import parse_csv

        with tempfile.TemporaryDirectory() as tmp:
            path = f"{tmp}/selftest.csv"
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("timestamp,src_ip,dst,dst_port,bytes_sent,bytes_received\n")
                fh.write("2026-01-01T00:00:00Z,10.0.0.5,ingest.example,443,10,20\n")
                fh.write("2026-01-01T00:01:00Z,10.0.0.5,ingest.example,443,10,20\n")
            parsed = parse_csv(path)
        ok = len(parsed) == 2 and parsed[0].dst == "ingest.example" and parsed[0].dst_port == 443
        results.append(
            {"name": "CSV ingest round-trip", "ok": ok, "detail": f"events={len(parsed)}"}
        )
    except Exception as exc:  # pragma: no cover - defensive
        results.append({"name": "CSV ingest round-trip", "ok": False, "detail": f"error: {exc}"})

    return results
