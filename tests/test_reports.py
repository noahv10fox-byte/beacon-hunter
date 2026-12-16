"""Tests for reporting outputs and package version consistency."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from beacon_hunter import __version__
from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import analyze_periodicity
from beacon_hunter.detection.scoring import score_finding
from beacon_hunter.detection.signals import compute_signals
from beacon_hunter.ingest.base import Event
from beacon_hunter.reporting.html_report import write_html
from beacon_hunter.reporting.json_report import write_json
from beacon_hunter.reporting.markdown_report import write_markdown
from beacon_hunter.reporting.sarif import write_sarif


def _finding():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = [
        Event(
            ts=base + timedelta(seconds=i * 60),
            src_ip="10.0.0.5",
            dst="evil-c2.example.com",
            dst_port=443,
            proto="tcp",
            bytes_sent=120,
            bytes_received=80,
            user_agent="python-requests/2.31",
        )
        for i in range(12)
    ]
    config = Config()
    periodicity = analyze_periodicity(events, min_samples=5)
    signals = compute_signals(events, periodicity, config, baseline=None)
    return score_finding(events, periodicity, signals, config, finding_counter=0)


def test_version_is_not_stale():
    assert __version__ == "0.10.0"


def test_json_report(tmp_path):
    f = _finding()
    out = tmp_path / "r.json"
    write_json([f], str(out), min_score=0)
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["version"] == __version__
    assert data["total_findings"] == 1
    assert data["findings"][0]["confidence"] in ("high", "medium", "low")
    assert "generated_at" in data


def test_sarif_report(tmp_path):
    f = _finding()
    out = tmp_path / "r.sarif"
    write_sarif([f], str(out), min_score=0)
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["version"] == __version__
    assert data["runs"][0]["results"]
    assert data["runs"][0]["results"][0]["properties"]["confidence"] in ("high", "medium", "low")


def test_html_report(tmp_path):
    f = _finding()
    out = tmp_path / "r.html"
    write_html([f], str(out), min_score=0)
    html = out.read_text(encoding="utf-8")
    assert "<table" in html.lower()
    assert "evil-c2.example.com" in html
    assert "Jitter Ratio" in html


def test_markdown_report(tmp_path):
    f = _finding()
    out = tmp_path / "r.md"
    write_markdown([f], str(out), min_score=0)
    md = out.read_text(encoding="utf-8")
    assert md.startswith("# Beacon Hunter Report")
    assert "evil-c2.example.com" in md
    assert "| ID |" in md


def test_report_escapes_pipe_in_markdown(tmp_path):
    f = _finding()
    f.dst = "evil|pipe.example.com"
    out = tmp_path / "r.md"
    write_markdown([f], str(out), min_score=0)
    md = out.read_text(encoding="utf-8")
    assert "evil\\|pipe.example.com" in md
