"""Tests for gzip ingest, CSV delimiter auto-detection, multi-file, and tuning."""

import gzip

from click.testing import CliRunner

from beacon_hunter.cli import main
from beacon_hunter.ingest.csv_ingest import parse_csv
from beacon_hunter.ingest.zeek_ingest import parse_zeek

ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]

CSV = (
    "timestamp,src_ip,dst,dst_port,proto,bytes_sent,bytes_received\n"
    "2026-12-06T10:00:00Z,1.1.1.1,evil.com,443,tcp,100,50\n"
    "2026-12-06T10:01:00Z,1.1.1.1,evil.com,443,tcp,100,50\n"
)


def test_gzip_csv(tmp_path):
    p = tmp_path / "logs.csv.gz"
    with gzip.open(p, "wt", encoding="utf-8") as f:
        f.write(CSV)
    events = parse_csv(str(p))
    assert len(events) == 2
    assert events[0].dst == "evil.com"


def test_semicolon_csv_autodetect(tmp_path):
    p = tmp_path / "semi.csv"
    p.write_text(
        "timestamp;src_ip;dst;dst_port;proto\n"
        "2026-12-06T10:00:00Z;1.1.1.1;evil.com;443;tcp\n"
        "2026-12-06T10:01:00Z;1.1.1.1;evil.com;443;tcp\n",
        encoding="utf-8",
    )
    events = parse_csv(str(p))  # delimiter=None -> sniffed
    assert len(events) == 2
    assert events[0].dst == "evil.com"
    assert events[0].dst_port == 443


def test_gzip_zeek(tmp_path):
    p = tmp_path / "conn.log.gz"
    content = (
        "#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tproto\torig_bytes\tresp_bytes\n"
        "1733482800.0\t10.0.0.1\tevil.com\t443\ttcp\t100\t50\n"
        "1733482860.0\t10.0.0.1\tevil.com\t443\ttcp\t100\t50\n"
    )
    with gzip.open(p, "wt", encoding="utf-8") as f:
        f.write(content)
    events = parse_zeek(str(p))
    assert len(events) == 2
    assert events[0].dst == "evil.com"


def test_multiple_input_files():
    runner = CliRunner()
    res = runner.invoke(
        main,
        [
            "analyze",
            str(ROOT / "examples/sample_telemetry.csv"),
            str(ROOT / "examples/sample_jitter.csv"),
            "--min-score",
            "50",
        ],
    )
    assert res.exit_code in (0, 1)
    # both files' destinations should be considered
    assert "evil-c2.example.com" in res.output
    assert "jitter-c2.example.com" in res.output


def test_min_samples_override_filters_groups():
    runner = CliRunner()
    res = runner.invoke(
        main,
        [
            "analyze",
            str(ROOT / "examples/sample_telemetry.csv"),
            "--min-samples",
            "1000",
            "--min-score",
            "0",
        ],
    )
    # No group has 1000 samples -> no findings -> exit 0
    assert res.exit_code == 0
