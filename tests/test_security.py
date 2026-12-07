"""Security regression tests: terminal/HTML/Markdown injection and sanitization."""

import io
from datetime import datetime, timedelta, timezone

from rich.console import Console

from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import analyze_periodicity
from beacon_hunter.detection.scoring import score_finding
from beacon_hunter.detection.signals import compute_signals
from beacon_hunter.ingest.base import Event
from beacon_hunter.reporting.console import print_findings
from beacon_hunter.reporting.html_report import write_html
from beacon_hunter.reporting.markdown_report import write_markdown
from beacon_hunter.safe import clean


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


def test_clean_strips_ansi_osc_and_controls():
    payload = "evil\x1b]0;PWNED\x07.com\x1b[31mred\x1b[0m\x00\x08"
    out = clean(payload)
    assert "\x1b" not in out
    assert "\x07" not in out
    assert "\x00" not in out
    assert "evil" in out and ".com" in out


def test_clean_collapses_newlines_and_caps_length():
    assert clean("a\nb\tc") == "a b c"
    long = "x" * 5000
    assert len(clean(long)) <= 2001  # capped + ellipsis


def test_clean_removes_bidi_overrides():
    out = clean("abc\u202edef")
    assert "\u202e" not in out


def test_console_output_has_no_escape_sequences():
    finding = _finding(dst="evil\x1b]0;PWNED\x07.example.com")
    buf = io.StringIO()
    original = print_findings.__globals__["console"]
    try:
        print_findings.__globals__["console"] = Console(file=buf, force_terminal=False)
        print_findings([finding], min_score=0)
    finally:
        print_findings.__globals__["console"] = original
    out = buf.getvalue()
    assert "\x1b]0;" not in out
    assert "\x07" not in out


def test_markdown_neutralizes_link_and_html_injection(tmp_path):
    finding = _finding(dst="[click](javascript:alert(1))<script>x</script>")
    out = tmp_path / "r.md"
    write_markdown([finding], str(out), min_score=0)
    md = out.read_text(encoding="utf-8")
    assert "<script>" not in md
    # brackets are backslash-escaped, so Markdown link syntax cannot form
    assert r"\[click\](javascript:" in md


def test_html_report_strips_control_chars_and_script(tmp_path):
    finding = _finding(dst="evil\x1b[31m\x00<script>alert(1)</script>.com")
    out = tmp_path / "r.html"
    write_html([finding], str(out), min_score=0)
    html = out.read_text(encoding="utf-8")
    assert "\x1b" not in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "Content-Security-Policy" in html


def test_json_report_strips_control_chars_and_caps(tmp_path):
    import json

    from beacon_hunter.reporting.json_report import write_json

    finding = _finding(dst="evil\x1b[31m\x00" + "A" * 5000 + ".com")
    out = tmp_path / "r.json"
    write_json([finding], str(out), min_score=0)
    raw = out.read_text(encoding="utf-8")
    assert "\x1b" not in raw
    assert "\x00" not in raw
    data = json.loads(raw)
    assert len(data["findings"][0]["dst"]) <= 2001
