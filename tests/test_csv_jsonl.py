"""Tests for CSV report, JSONL streaming ingest, and the --fail-on gate."""

import csv
import json
from datetime import datetime, timedelta, timezone

from click.testing import CliRunner

from beacon_hunter.cli import main
from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import analyze_periodicity
from beacon_hunter.detection.scoring import score_finding
from beacon_hunter.detection.signals import compute_signals
from beacon_hunter.ingest.base import Event
from beacon_hunter.ingest.json_ingest import parse_json, parse_jsonl
from beacon_hunter.reporting.csv_report import write_csv

ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]


def _finding(dst="evil.example.com"):
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = [
        Event(
            ts=base + timedelta(seconds=i * 60),
            src_ip="10.0.0.5",
            dst=dst,
            dst_port=443,
            proto="tcp",
            bytes_sent=100,
            bytes_received=50,
        )
        for i in range(12)
    ]
    cfg = Config()
    p = analyze_periodicity(events, min_samples=5)
    sig = compute_signals(events, p, cfg, baseline=None)
    return score_finding(events, p, sig, cfg, finding_counter=0)


def test_csv_report_headers_and_row(tmp_path):
    out = tmp_path / "r.csv"
    write_csv([_finding()], str(out), min_score=0)
    rows = list(csv.reader(out.read_text(encoding="utf-8").splitlines()))
    assert rows[0][:3] == ["finding_id", "src_ip", "dst"]
    assert len(rows) == 2
    assert rows[1][2] == "evil.example.com"


def test_csv_report_neutralizes_formula_injection(tmp_path):
    out = tmp_path / "r.csv"
    write_csv([_finding(dst="=cmd|' /C calc'!A0")], str(out), min_score=0)
    row = list(csv.reader(out.read_text(encoding="utf-8").splitlines()))[1]
    dst_cell = row[2]
    assert dst_cell.startswith("'="), dst_cell


def test_jsonl_streaming_skips_bad_lines(tmp_path):
    p = tmp_path / "e.jsonl"
    lines = [
        json.dumps(
            {
                "timestamp": "2026-12-06T10:00:00Z",
                "src_ip": "1.1.1.1",
                "dst": "x.com",
                "dst_port": 443,
            }
        ),
        "not json",
        json.dumps([1, 2, 3]),  # not an object
        "   ",
        json.dumps(
            {
                "timestamp": "2026-12-06T10:01:00Z",
                "src_ip": "1.1.1.1",
                "dst": "x.com",
                "dst_port": "443.0",
            }
        ),
    ]
    p.write_text("\n".join(lines), encoding="utf-8")
    events = parse_jsonl(str(p))
    assert len(events) == 2
    assert events[1].dst_port == 443


def test_parse_json_falls_back_to_jsonl(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text(
        "\n".join(
            json.dumps(
                {
                    "timestamp": f"2026-12-06T10:0{i}:00Z",
                    "src_ip": "1.1.1.1",
                    "dst": "x.com",
                    "dst_port": 443,
                }
            )
            for i in range(3)
        ),
        encoding="utf-8",
    )
    events = parse_json(str(p))
    assert len(events) == 3


def test_fail_on_none_never_fails():
    runner = CliRunner()
    res = runner.invoke(
        main,
        [
            "analyze",
            str(ROOT / "examples/sample_telemetry.csv"),
            "--min-score",
            "60",
            "--fail-on",
            "none",
        ],
    )
    assert res.exit_code == 0


def test_fail_on_low_fails_on_findings():
    runner = CliRunner()
    res = runner.invoke(
        main,
        [
            "analyze",
            str(ROOT / "examples/sample_telemetry.csv"),
            "--min-score",
            "60",
            "--fail-on",
            "low",
        ],
    )
    assert res.exit_code == 1


def test_fail_on_high_ignores_medium_confidence():
    runner = CliRunner()
    res = runner.invoke(
        main,
        [
            "analyze",
            str(ROOT / "examples/sample_telemetry.csv"),
            "--min-score",
            "60",
            "--fail-on",
            "high",
        ],
    )
    assert res.exit_code == 0
