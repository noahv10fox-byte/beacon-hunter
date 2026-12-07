"""Tests for robustness against messy telemetry values (no crashes, no dropped rows)."""

from beacon_hunter.ingest.csv_ingest import parse_csv, to_int


def test_to_int_variants():
    assert to_int("443") == 443
    assert to_int("443.0") == 443
    assert to_int("") is None
    assert to_int("-") is None
    assert to_int(None) is None
    assert to_int("abc") is None
    assert to_int("abc", 0) == 0
    assert to_int(True) == 1


def test_csv_keeps_rows_with_float_and_blank_numbers(tmp_path):
    p = tmp_path / "messy.csv"
    p.write_text(
        "timestamp,src_ip,dst,dst_port,proto,bytes_sent,bytes_received,user_agent\n"
        "2026-12-06T10:00:00Z,10.0.0.1,evil.com,443.0,tcp,100.0,,python-requests\n"
        "2026-12-06T10:01:00Z,10.0.0.1,evil.com,-,tcp,-,-,-\n"
        "2026-12-06T10:02:00Z,10.0.0.1,evil.com,abc,tcp,xyz,50,python-requests\n",
        encoding="utf-8",
    )
    events = parse_csv(str(p))
    # All three rows should survive even though some numbers are malformed
    assert len(events) == 3
    assert events[0].dst_port == 443
    assert events[0].bytes_sent == 100
    assert events[1].dst_port is None
    assert events[2].dst_port is None
    assert events[2].bytes_received == 50


def test_csv_missing_timestamp_does_not_crash(tmp_path):
    p = tmp_path / "no_ts.csv"
    p.write_text(
        "timestamp,src_ip,dst,dst_port\n"
        ",10.0.0.1,evil.com,443\n",
        encoding="utf-8",
    )
    events = parse_csv(str(p))
    assert len(events) == 1
    assert events[0].ts is None
