"""Ingest hardening: long cells, odd headers, CRLF Zeek, corrupt gzip, deep JSON."""

from __future__ import annotations

import gzip
import json

from beacon_hunter.ingest.csv_ingest import parse_csv, to_port
from beacon_hunter.ingest.json_ingest import parse_json, parse_jsonl
from beacon_hunter.ingest.zeek_ingest import parse_zeek

HEADER = "timestamp,src_ip,dst,dst_port,proto,bytes_sent,bytes_received,user_agent"


def test_long_csv_cell_does_not_abort_parsing(tmp_path):
    path = tmp_path / "long.csv"
    ua = "M" * 200_000  # beyond the stdlib 128 KiB field limit
    path.write_text(
        f"{HEADER}\n2026-01-01T00:00:00Z,10.0.0.1,a.example,443,tcp,1,2,{ua}\n"
        f"2026-01-01T00:01:00Z,10.0.0.1,a.example,443,tcp,1,2,short\n",
        encoding="utf-8",
    )
    events = parse_csv(str(path))
    assert len(events) == 2
    assert events[0].user_agent is not None and len(events[0].user_agent) == 200_000


def test_trailing_delimiter_header_does_not_crash(tmp_path):
    path = tmp_path / "trailing.csv"
    path.write_text(
        "timestamp,src_ip,dst,dst_port,\n2026-01-01T00:00:00Z,10.0.0.1,a.example,443,\n",
        encoding="utf-8",
    )
    events = parse_csv(str(path))
    assert len(events) == 1 and events[0].dst == "a.example"


def test_crlf_zeek_log_has_no_stray_carriage_returns(tmp_path):
    path = tmp_path / "conn.log"
    path.write_text(
        "#separator \x09\r\n"
        "#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tproto\torig_bytes\tresp_bytes\r\n"
        "1767225600.0\t10.0.0.5\t1.2.3.4\t443\ttcp\t100\t200\r\n",
        encoding="utf-8",
    )
    events = parse_zeek(str(path))
    assert len(events) == 1
    assert events[0].proto == "tcp"
    assert events[0].dst == "1.2.3.4"
    assert events[0].dst_port == 443


def test_corrupt_gzip_returns_partial_without_raising(tmp_path):
    csv_path = tmp_path / "events.csv"
    csv_path.write_text(
        "\n".join(
            [HEADER]
            + [f"2026-01-01T00:0{i}:00Z,10.0.0.1,a.example,443,tcp,1,2,ua" for i in range(9)]
        )
        + "\n",
        encoding="utf-8",
    )
    gz_path = tmp_path / "events.csv.gz"
    with gzip.open(gz_path, "wb") as fh:
        fh.write(csv_path.read_bytes())
    data = gz_path.read_bytes()
    gz_path.write_bytes(data[:-12])  # truncated stream

    assert len(parse_csv(str(gz_path))) <= 9  # no exception
    assert parse_json(str(gz_path)) is not None


def test_deeply_nested_json_does_not_raise(tmp_path):
    path = tmp_path / "deep.json"
    path.write_text("[" * 100000 + "]" * 100000, encoding="utf-8")
    assert parse_json(str(path)) == []


def test_jsonl_skips_bad_lines_and_keeps_good_ones(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(
        json.dumps({"timestamp": "2026-01-01T00:00:00Z", "src_ip": "10.0.0.1", "dst": "a.example"})
        + "\n{not json}\n\n"
        + json.dumps(
            {"timestamp": "2026-01-01T00:01:00Z", "src_ip": "10.0.0.1", "dst": "a.example"}
        )
        + "\n",
        encoding="utf-8",
    )
    assert len(parse_jsonl(str(path))) == 2


def test_port_range_enforced():
    assert to_port("443") == 443
    assert to_port(65535) == 65535
    assert to_port(70000) is None
    assert to_port("-1") is None
    assert to_port("inf") is None


def test_timestamp_formats_unchanged():
    from beacon_hunter.ingest.base import parse_ts

    assert parse_ts("2026-01-01T00:00:00Z").isoformat() == "2026-01-01T00:00:00+00:00"
    assert parse_ts("2026-01-01T00:00:00.250Z").microsecond == 250000
    assert parse_ts("2026-01-01T00:00:00+02:00").utcoffset().total_seconds() == 7200
    assert parse_ts("2026-01-01 12:34:56").hour == 12
    assert parse_ts("01/Jan/2026:00:00:00 +0000").year == 2026
    assert parse_ts("1767225600000").year == 2026  # epoch milliseconds
    assert parse_ts("garbage") is None
    assert parse_ts("") is None
