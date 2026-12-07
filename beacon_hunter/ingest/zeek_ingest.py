"""Zeek conn.log / dns.log ingest."""

from __future__ import annotations

from typing import Dict, List

from .base import Event, parse_ts
from .csv_ingest import to_int


def _parse_zeek_file(path: str, source: str, is_dns: bool = False) -> List[Event]:
    events: List[Event] = []
    fields: List[str] = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#"):
                continue
            if not fields:
                continue
            cols = line.split("\t")
            if len(cols) < len(fields):
                continue
            row: Dict[str, str] = dict(zip(fields, cols))

            ts = parse_ts(row.get("ts"))
            src_ip = (row.get("id.orig_h") or "").strip()

            if is_dns:
                dst = (row.get("query") or row.get("id.resp_h") or "").strip().lower()
                dst_port = 53
                proto = "udp"
                bytes_sent = to_int(row.get("orig_bytes"), 0) or 0
                bytes_received = to_int(row.get("resp_bytes"), 0) or 0
            else:
                dst = (row.get("id.resp_h") or "").strip().lower()
                # Prefer host name / TLS SNI / HTTP host if available
                host = row.get("host") or row.get("server_name")
                if host and host != "-":
                    dst = host.lower()
                dst_port = to_int(row.get("id.resp_p"))
                proto = (row.get("proto") or "tcp").strip().lower()
                bytes_sent = to_int(row.get("orig_bytes"), 0) or 0
                bytes_received = to_int(row.get("resp_bytes"), 0) or 0

            events.append(
                Event(
                    ts=ts,
                    src_ip=src_ip,
                    dst=dst,
                    dst_port=dst_port,
                    proto=proto,
                    bytes_sent=bytes_sent,
                    bytes_received=bytes_received,
                    source=source,
                    raw=row,
                )
            )
    return events


def parse_zeek(path: str) -> List[Event]:
    """Parse a Zeek conn.log (tab-separated) into normalized events."""
    return _parse_zeek_file(path, source="zeek", is_dns=False)


def parse_zeek_dns(path: str) -> List[Event]:
    """Parse a Zeek dns.log into normalized DNS events (dst = query name)."""
    return _parse_zeek_file(path, source="zeek-dns", is_dns=True)
