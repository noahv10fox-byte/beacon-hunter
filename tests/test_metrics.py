"""Prometheus textfile metrics output."""

from __future__ import annotations

from datetime import datetime, timezone

from click.testing import CliRunner

from beacon_hunter.cli import main
from beacon_hunter.detection.periodicity import PeriodicityResult
from beacon_hunter.detection.scoring import Finding
from beacon_hunter.detection.signals import SignalSet
from beacon_hunter.reporting.metrics import write_prometheus


def _finding(score=88.0, confidence="high", interval=60.0) -> Finding:
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return Finding(
        finding_id="BH-0001",
        src_ip="10.0.0.5",
        dst="evil.example",
        dst_port=443,
        proto="tcp",
        score=score,
        grade="B",
        confidence=confidence,
        sample_count=20,
        first_seen=now,
        last_seen=now,
        periodicity=PeriodicityResult(sample_count=20, mean_interval=interval, cv=0.02),
        signals=SignalSet(),
    )


def test_metrics_contains_expected_series(tmp_path):
    out = tmp_path / "beacon.prom"
    write_prometheus(
        [_finding(), _finding(score=55.0, confidence="low")], str(out), min_score=70, suppressed=2
    )
    text = out.read_text(encoding="utf-8")
    assert 'beacon_hunter_findings{confidence="high"} 1' in text
    assert 'beacon_hunter_findings{confidence="low"} 0' in text  # below threshold
    assert "beacon_hunter_findings_total 1" in text
    assert "beacon_hunter_suppressed_total 2" in text
    assert "beacon_hunter_top_score 88.0" in text
    assert "beacon_hunter_mean_interval_seconds 60.00" in text
    assert "# TYPE beacon_hunter_findings_total gauge" in text


def test_metrics_empty_run(tmp_path):
    out = tmp_path / "empty.prom"
    write_prometheus([], str(out))
    text = out.read_text(encoding="utf-8")
    assert "beacon_hunter_findings_total 0" in text
    assert "beacon_hunter_top_score 0.0" in text


def test_cli_writes_metrics(tmp_path):
    csv = tmp_path / "events.csv"
    lines = ["timestamp,src_ip,dst,dst_port,proto,bytes_sent,bytes_received"]
    base = datetime(2026, 1, 5, 9, 0, tzinfo=timezone.utc)
    for i in range(20):
        ts = base.timestamp() + i * 60
        lines.append(f"{ts},10.0.0.5,evil.example,443,tcp,120,80")
    csv.write_text("\n".join(lines) + "\n", encoding="utf-8")
    out = tmp_path / "run.prom"
    res = CliRunner().invoke(
        main,
        ["analyze", str(csv), "--metrics-out", str(out), "--fail-on", "none"],
    )
    assert res.exit_code == 0, res.output
    text = out.read_text(encoding="utf-8")
    assert "beacon_hunter_findings_total" in text
    assert "Metrics written" in res.output
