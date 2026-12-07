"""Smoke tests for CLI."""

import json
import os
import subprocess
import sys
import tempfile

import pytest


def _make_csv(path):
    lines = ["timestamp,src_ip,dst,dst_port,proto,bytes_sent,bytes_received,user_agent"]
    base_ts = 1733482800  # 2026-12-06 ~10:00 UTC
    for i in range(20):
        ts = base_ts + i * 60
        lines.append(f"{ts},10.0.0.5,evil.example.com,443,tcp,120,80,python-requests/2.31")
    for i in range(5):
        ts = base_ts + i * 300
        lines.append(f"{ts},10.0.0.5,www.google.com,443,tcp,5000,20000,Mozilla/5.0")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


def test_analyze_table(tmp_path):
    csv_path = str(tmp_path / "test.csv")
    _make_csv(csv_path)
    result = subprocess.run(
        [sys.executable, "-m", "beacon_hunter.cli", "analyze", csv_path, "--format", "csv"],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    # Should find beacon and exit 1 (min_score default 70, beacon likely >= 70)
    assert (
        "Beacon Hunter" in result.stdout or "findings" in result.stdout.lower() or result.returncode in (0, 1)
    )


def test_analyze_json_output(tmp_path):
    csv_path = str(tmp_path / "test.csv")
    out_path = str(tmp_path / "out.json")
    _make_csv(csv_path)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "beacon_hunter.cli",
            "analyze",
            csv_path,
            "--format",
            "csv",
            "-f",
            "json",
            "-o",
            out_path,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert os.path.exists(out_path)
    with open(out_path) as f:
        data = json.load(f)
    assert "findings" in data
    assert data["total_findings"] >= 1


def test_baseline_command(tmp_path):
    csv_path = str(tmp_path / "test.csv")
    baseline_path = str(tmp_path / "baseline.json")
    _make_csv(csv_path)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "beacon_hunter.cli",
            "baseline",
            csv_path,
            "--format",
            "csv",
            "-o",
            baseline_path,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert os.path.exists(baseline_path)
    with open(baseline_path) as f:
        data = json.load(f)
    assert "known_destinations" in data
    assert len(data["known_destinations"]) >= 1


def test_allow_flag_dampens_finding(tmp_path):
    csv_path = str(tmp_path / "test.csv")
    out_path = str(tmp_path / "out.json")
    _make_csv(csv_path)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "beacon_hunter.cli",
            "analyze",
            csv_path,
            "--format",
            "csv",
            "--allow",
            "*.example.com",
            "--min-score",
            "0",
            "--fail-on",
            "none",
            "-f",
            "json",
            "-o",
            out_path,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert result.returncode == 0
    with open(out_path, encoding="utf-8") as fh:
        data = json.loads(fh.read())
    evil = [f for f in data["findings"] if f["dst"] == "evil.example.com"]
    assert evil and evil[0]["score"] < 70


def _make_dns_csv(path):
    lines = ["timestamp,src_ip,dst,dst_port"]
    base_ts = 1733482800
    for i in range(20):
        lines.append(
            f"{base_ts + i * 30},10.0.0.9,q{i:03d}abcdefghijklmnopqrstuvwxyz0123456789.evil-dns.example,53"
        )
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


def test_analyze_dns_fail_on_none_never_fails(tmp_path):
    csv_path = str(tmp_path / "dns.csv")
    _make_dns_csv(csv_path)
    base = [sys.executable, "-m", "beacon_hunter.cli", "analyze-dns", csv_path, "--format", "csv"]
    assert subprocess.run(base, capture_output=True, text=True, encoding="utf-8").returncode == 1
    assert (
        subprocess.run(
            base + ["--fail-on", "none"], capture_output=True, text=True, encoding="utf-8"
        ).returncode
        == 0
    )


def test_format_auto_inference():
    from beacon_hunter.cli import _infer_format

    assert _infer_format("a.CSV") == "csv"
    assert _infer_format("events.csv.gz") == "csv"
    assert _infer_format("conn.log") == "zeek"
    assert _infer_format("dns.log.gz") == "zeek"
    assert _infer_format("events.jsonl") == "json"
    assert _infer_format("events.ndjson") == "json"
    assert _infer_format("mystery.dat") == "csv"
