"""Tests for telemetry ingest."""

import json

from beacon_hunter.ingest.base import normalize_events
from beacon_hunter.ingest.csv_ingest import parse_csv
from beacon_hunter.ingest.json_ingest import parse_json
from beacon_hunter.ingest.zeek_ingest import parse_zeek


def test_csv_parse(tmp_path):
    p = tmp_path / "test.csv"
    p.write_text(
        "timestamp,src_ip,dst,dst_port,proto,bytes_sent,bytes_received,user_agent\n"
        "2026-12-06T10:00:00Z,10.0.0.1,evil.com,443,tcp,100,50,python-requests\n"
        "2026-12-06T10:01:00Z,10.0.0.1,evil.com,443,tcp,100,50,python-requests\n",
        encoding="utf-8",
    )
    events = parse_csv(str(p))
    assert len(events) == 2
    assert events[0].src_ip == "10.0.0.1"
    assert events[0].dst == "evil.com"
    assert events[0].dst_port == 443
    assert events[0].bytes_sent == 100


def test_json_array_parse(tmp_path):
    p = tmp_path / "test.json"
    data = [
        {
            "timestamp": "2026-12-06T10:00:00Z",
            "src_ip": "10.0.0.1",
            "dst": "evil.com",
            "dst_port": 443,
            "bytes_sent": 100,
        },
        {
            "timestamp": "2026-12-06T10:01:00Z",
            "src_ip": "10.0.0.1",
            "dst": "evil.com",
            "dst_port": 443,
            "bytes_sent": 100,
        },
    ]
    p.write_text(json.dumps(data), encoding="utf-8")
    events = parse_json(str(p))
    assert len(events) == 2
    assert events[1].ts is not None


def test_jsonl_parse(tmp_path):
    p = tmp_path / "test.jsonl"
    lines = [
        json.dumps(
            {
                "timestamp": "2026-12-06T10:00:00Z",
                "src_ip": "10.0.0.1",
                "dst": "evil.com",
                "dst_port": 443,
            }
        ),
        json.dumps(
            {
                "timestamp": "2026-12-06T10:01:00Z",
                "src_ip": "10.0.0.1",
                "dst": "evil.com",
                "dst_port": 443,
            }
        ),
    ]
    p.write_text("\n".join(lines), encoding="utf-8")
    events = parse_json(str(p))
    assert len(events) == 2


def test_zeek_parse(tmp_path):
    p = tmp_path / "conn.log"
    content = (
        "#separator \\x09\n"
        "#set_separator\t,\n"
        "#empty_field\t-\n"
        "#unset_field\t-\n"
        "#path\tconn\n"
        "#open\t2026-12-06-10-00-00\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\torig_bytes\tresp_bytes\n"
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\tcount\n"
        "1733482800.000000\tCxxx\t10.0.0.1\t12345\tevil.com\t443\ttcp\t100\t50\n"
        "1733482860.000000\tCyyy\t10.0.0.1\t12346\tevil.com\t443\ttcp\t100\t50\n"
    )
    p.write_text(content, encoding="utf-8")
    events = parse_zeek(str(p))
    assert len(events) == 2
    assert events[0].src_ip == "10.0.0.1"
    assert events[0].dst == "evil.com"
    assert events[0].dst_port == 443


def test_normalize_filters_invalid():
    from beacon_hunter.ingest.base import Event, parse_ts

    base = parse_ts("2026-12-06T10:00:00Z")
    events = [
        Event(ts=base, src_ip="10.0.0.1", dst="evil.com"),
        Event(ts=None, src_ip="10.0.0.1", dst="evil.com"),
        Event(ts=base, src_ip="", dst="evil.com"),
    ]
    clean = normalize_events(events)
    assert len(clean) == 1
