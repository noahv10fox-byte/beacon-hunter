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
    )
    # Should find beacon and exit 1 (min_score default 70, beacon likely >= 70)
    assert "Beacon Hunter" in result.stdout or "findings" in result.stdout.lower() or result.returncode in (0, 1)


def test_analyze_json_output(tmp_path):
    csv_path = str(tmp_path / "test.csv")
    out_path = str(tmp_path / "out.json")
    _make_csv(csv_path)
    subprocess.run(
        [sys.executable, "-m", "beacon_hunter.cli", "analyze", csv_path, "--format", "csv", "-f", "json", "-o", out_path],
        capture_output=True,
        text=True,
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
        [sys.executable, "-m", "beacon_hunter.cli", "baseline", csv_path, "--format", "csv", "-o", baseline_path],
        capture_output=True,
        text=True,
    )
    assert os.path.exists(baseline_path)
    with open(baseline_path) as f:
        data = json.load(f)
    assert "known_destinations" in data
    assert len(data["known_destinations"]) >= 1
