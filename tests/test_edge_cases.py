"""Regression tests for edge cases and crash bugs found in the audit."""

import io
import json
from datetime import datetime, timezone

import pytest
from rich.console import Console

from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import analyze_periodicity
from beacon_hunter.detection.scoring import score_finding
from beacon_hunter.detection.signals import compute_signals
from beacon_hunter.ingest.base import Event, parse_ts
from beacon_hunter.ingest.json_ingest import parse_json
from beacon_hunter.reporting.console import print_findings
from beacon_hunter.reporting.html_report import write_html


@pytest.mark.parametrize(
    "bad", ["nan", "inf", "-inf", "NaN", float("nan"), float("inf"), 1e20, -1e20]
)
def test_parse_ts_never_crashes_on_non_finite_or_out_of_range(bad):
    # Must return None, never raise OverflowError/OSError/ValueError
    assert parse_ts(bad) is None


def test_parse_ts_valid_inputs():
    assert parse_ts("1733482800") is not None
    assert parse_ts(1733482800000) is not None  # milliseconds
    assert parse_ts("2026-12-06T10:00:00Z") is not None
    assert parse_ts(datetime(2026, 12, 6, tzinfo=timezone.utc)) is not None


def test_parse_ts_rejects_bool():
    assert parse_ts(True) is None
    assert parse_ts(False) is None


def test_config_from_file_yaml_list_does_not_crash(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_text("- a\n- b\n", encoding="utf-8")
    cfg = Config.from_file(str(p))
    assert cfg.min_score == 70  # defaults


def test_config_from_file_scalar_does_not_crash(tmp_path):
    p = tmp_path / "scalar.yaml"
    p.write_text("just a string\n", encoding="utf-8")
    cfg = Config.from_file(str(p))
    assert cfg.min_score == 70


def test_json_ingest_float_string_numbers(tmp_path):
    p = tmp_path / "e.json"
    p.write_text(
        json.dumps(
            [
                {
                    "timestamp": "2026-12-06T10:00:00Z",
                    "src_ip": "1.1.1.1",
                    "dst": "x.com",
                    "dst_port": "443.0",
                    "bytes_sent": "100.0",
                }
            ]
        ),
        encoding="utf-8",
    )
    events = parse_json(str(p))
    assert len(events) == 1
    assert events[0].dst_port == 443
    assert events[0].bytes_sent == 100


def test_group_key_with_proto_none():
    e = Event(
        ts=datetime(2026, 1, 1, tzinfo=timezone.utc), src_ip="1.1.1.1", dst="x.com", proto=None
    )
    assert e.group_key == "1.1.1.1|x.com|0|tcp"


def _making():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = [
        Event(
            ts=base.fromtimestamp(base.timestamp() + i * 60, tz=timezone.utc),
            src_ip="10.0.0.5",
            dst="evil[red]c2.example.com",
            dst_port=443,
            proto="tcp",
            bytes_sent=100,
            bytes_received=50,
        )
        for i in range(12)
    ]
    config = Config()
    periodicity = analyze_periodicity(events, min_samples=5)
    signals = compute_signals(events, periodicity, config, baseline=None)
    return events, periodicity, signals, config


def test_console_does_not_break_on_rich_markup_in_destination():
    events, periodicity, signals, config = _making()
    finding = score_finding(events, periodicity, signals, config, finding_counter=0)
    buf = io.StringIO()
    original = print_findings.__globals__["console"]
    try:
        print_findings.__globals__["console"] = Console(file=buf, force_terminal=False)
        print_findings([finding], min_score=0)
    finally:
        print_findings.__globals__["console"] = original
    out = buf.getvalue()
    assert "evil" in out


def test_signals_does_not_crash_with_none_timestamp():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = [Event(ts=base, src_ip="10.0.0.5", dst="x.com", dst_port=443, proto="tcp")]
    periodicity = analyze_periodicity(events, min_samples=1)
    # Inject a None ts to exercise the guard
    events.append(Event(ts=None, src_ip="10.0.0.5", dst="x.com", dst_port=443, proto="tcp"))
    ss = compute_signals(events, periodicity, Config(), baseline=None)
    assert ss is not None


def test_html_report_escapes_script_in_destination(tmp_path):
    events, periodicity, signals, config = _making()
    finding = score_finding(events, periodicity, signals, config, finding_counter=0)
    finding.dst = "<script>alert(1)</script>.example.com"
    out = tmp_path / "r.html"
    write_html([finding], str(out), min_score=0)
    html = out.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_config_coerces_quoted_numbers():
    cfg = Config(min_score="80", jitter_tolerance="0.3", unusual_ports=["4444", "1337"])
    assert cfg.min_score == 80 and isinstance(cfg.min_score, int)
    assert cfg.jitter_tolerance == 0.3 and isinstance(cfg.jitter_tolerance, float)
    assert cfg.unusual_ports == [4444, 1337]


def test_bad_yaml_cli_gives_clean_error(tmp_path):
    import subprocess
    import sys

    bad = tmp_path / "bad.yaml"
    bad.write_text("matrix: [unclosed\n", encoding="utf-8")
    csv = tmp_path / "t.csv"
    csv.write_text("timestamp,src_ip,dst\n2026-12-06T10:00:00Z,1.1.1.1,x.com\n", encoding="utf-8")
    r = subprocess.run(
        [sys.executable, "-m", "beacon_hunter.cli", "analyze", str(csv), "--config", str(bad)],
        capture_output=True,
        text=True,
    )
    assert r.returncode != 0
    assert "Traceback" not in r.stderr
    assert "Error" in r.stderr or "Invalid YAML" in r.stderr
