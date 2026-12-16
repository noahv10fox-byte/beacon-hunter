"""Tests for MITRE ATT&CK annotation and its propagation to every report."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone

import pytest

from beacon_hunter.detection.dns_beacon import DnsFinding
from beacon_hunter.detection.periodicity import PeriodicityResult
from beacon_hunter.detection.scoring import Finding
from beacon_hunter.detection.signals import Signal, SignalSet
from beacon_hunter.ingest.base import Event
from beacon_hunter.mitre import dns_techniques, format_ids, techniques_for


def _periodicity() -> PeriodicityResult:
    return PeriodicityResult(
        sample_count=24,
        mean_interval=60.0,
        std_interval=1.5,
        cv=0.025,
        dominant_period=60.0,
        jitter_ratio=0.95,
        is_periodic=True,
        is_jittered=False,
    )


def _finding(port: int = 443, signals=None) -> Finding:
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    ss = SignalSet(
        signals if signals is not None else [Signal("periodicity", 95.0, 0.3, "CV=0.02")]
    )
    return Finding(
        finding_id="BH-0001",
        src_ip="10.0.0.5",
        dst="203.0.113.10",
        dst_port=port,
        proto="tcp",
        score=88.0,
        grade="B",
        confidence="high",
        sample_count=24,
        first_seen=now,
        last_seen=now,
        periodicity=_periodicity(),
        signals=ss,
        events=[Event(ts=now, src_ip="10.0.0.5", dst="203.0.113.10", dst_port=port)],
    )


def test_web_port_selects_web_subtechnique():
    assert [t["id"] for t in techniques_for(_finding(443))] == ["T1071.001"]
    assert [t["id"] for t in techniques_for(_finding(53))] == ["T1071"]
    assert techniques_for(_finding(443))[0]["url"].startswith(
        "https://attack.mitre.org/techniques/"
    )


def test_unusual_port_and_volume_add_techniques():
    signals = [
        Signal("periodicity", 95.0, 0.3, "periodic"),
        Signal("unusual_port", 60.0, 0.08, "port 4444"),
        Signal("volume_anomaly", 50.0, 0.07, "10x baseline"),
    ]
    ids = [t["id"] for t in techniques_for(_finding(4444, signals))]
    assert ids == ["T1071", "T1571", "T1105"]
    assert format_ids(techniques_for(_finding(4444, signals))) == "T1071, T1571, T1105"


def test_unfired_signals_are_not_mapped():
    signals = [Signal("unusual_port", 0.0, 0.08, "port 443 is common")]
    assert [t["id"] for t in techniques_for(_finding(443, signals))] == ["T1071.001"]


def test_dns_techniques_dga_and_plain():
    dns = DnsFinding(
        src_ip="10.0.0.5",
        base_domain="example.com",
        query_count=40,
        unique_subdomains=35,
        avg_subdomain_len=42.0,
        max_entropy=4.1,
        periodicity=_periodicity(),
        score=80.0,
        grade="B",
        confidence="high",
        signals=[
            {"name": "high_entropy", "score": 20, "evidence": "entropy 4.1"},
            {"name": "periodic_dns", "score": 40, "evidence": "CV=0.02"},
        ],
    )
    assert [t["id"] for t in dns_techniques(dns)] == ["T1071.004", "T1568.002"]

    dns.signals = [{"name": "periodic_dns", "score": 40, "evidence": "CV=0.02"}]
    assert [t["id"] for t in dns_techniques(dns)] == ["T1071.004"]


@pytest.mark.parametrize("writer", ["json", "csv", "sarif", "markdown"])
def test_mitre_reaches_every_report(writer, tmp_path):
    from beacon_hunter.reporting.csv_report import write_csv
    from beacon_hunter.reporting.json_report import write_json
    from beacon_hunter.reporting.markdown_report import write_markdown
    from beacon_hunter.reporting.sarif import write_sarif

    f = _finding(443)
    out = tmp_path / f"report.{writer}"
    if writer == "json":
        write_json([f], str(out))
        data = json.loads(out.read_text(encoding="utf-8"))
        assert data["findings"][0]["mitre"][0]["id"] == "T1071.001"
    elif writer == "csv":
        write_csv([f], str(out))
        with out.open(newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        assert rows[0]["mitre"] == "T1071.001"
    elif writer == "sarif":
        write_sarif([f], str(out))
        data = json.loads(out.read_text(encoding="utf-8"))
        props = data["runs"][0]["results"][0]["properties"]
        assert props["mitre"][0]["id"] == "T1071.001"
        assert "T1071.001" in props["tags"]
    else:
        write_markdown([f], str(out))
        text = out.read_text(encoding="utf-8")
        assert "ATT&CK: `T1071.001`" in text
