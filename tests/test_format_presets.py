"""Out-of-the-box parsing for common exports: AWS VPC, Palo Alto, generic CSV."""

from __future__ import annotations

from beacon_hunter.ingest.csv_ingest import parse_csv


def test_aws_vpc_flow_logs_space_delimited(tmp_path):
    path = tmp_path / "vpc.log"
    header = "version account-id interface-id srcaddr dstaddr srcport dstport protocol bytes start end action"
    rows = [
        header,
        "2 123456789012 eni-0abc 10.0.0.5 198.51.100.23 51515 443 6 900 1767225600 1767225660 ACCEPT",
        "2 123456789012 eni-0abc 10.0.0.5 198.51.100.23 51516 443 6 900 1767225720 1767225780 ACCEPT",
    ]
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    events = parse_csv(str(path))
    assert len(events) == 2
    assert events[0].src_ip == "10.0.0.5"
    assert events[0].dst == "198.51.100.23"
    assert events[0].dst_port == 443
    assert events[0].proto == "6"  # numeric IANA protocol, passed through
    assert events[0].bytes_sent == 900


def test_palo_alto_csv_header(tmp_path):
    path = tmp_path / "pan.csv"
    path.write_text(
        "Receive Time,Source address,Destination address,Destination Port,Application,Bytes Sent,Bytes Received\n"
        '"2026-01-05 09:00:00",10.0.1.10,203.0.113.9,443,ssl,120,400\n'
        '"2026-01-05 09:01:00",10.0.1.10,203.0.113.9,443,ssl,120,400\n',
        encoding="utf-8",
    )
    events = parse_csv(str(path))
    assert len(events) == 2
    assert events[0].src_ip == "10.0.1.10"
    assert events[0].dst == "203.0.113.9"
    assert events[0].dst_port == 443
    assert events[0].bytes_sent == 120


def test_cloudflare_like_headers(tmp_path):
    path = tmp_path / "cf.csv"
    path.write_text(
        "EdgeStartTimestamp,ClientIP,ClientRequestHost,ClientRequestMethod,EdgeResponseStatus,ClientRequestUserAgent\n"
        "2026-01-05T09:00:00Z,10.0.0.7,api.evil.example,POST,200,curl/8.0\n",
        encoding="utf-8",
    )
    events = parse_csv(str(path))
    assert len(events) == 1
    assert events[0].dst == "api.evil.example"
    assert events[0].method == "POST"
    assert events[0].status_code == 200


def test_comma_csv_still_wins_over_spaces(tmp_path):
    path = tmp_path / "normal.csv"
    path.write_text(
        "timestamp,src_ip,dst,dst_port,user_agent\n"
        "2026-01-05T09:00:00Z,10.0.0.5,evil.example,443,Mozilla/5.0 (Windows NT 10.0)\n",
        encoding="utf-8",
    )
    events = parse_csv(str(path))
    assert len(events) == 1
    assert events[0].dst == "evil.example"
    assert events[0].user_agent == "Mozilla/5.0 (Windows NT 10.0)"
