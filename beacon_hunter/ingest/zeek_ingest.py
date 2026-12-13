"""Zeek conn.log / dns.log ingest."""

from __future__ import annotations

from typing import Dict, List

from .base import Event, parse_ts
from .csv_ingest import to_int, to_port
from .io_utils import open_text


def _parse_zeek_file(path: str, source: str, is_dns: bool = False) -> List[Event]:
    events: List[Event] = []
    fields: List[str] = []
    sep = "\t"
    try:
        fh = open_text(path)
    except (OSError, EOFError, UnicodeError):
        return events
    with fh as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            if line.startswith("#separator"):
                # Zeek may declare its field separator, e.g. "#separator \x09".
                raw = line[len("#separator") :].strip()
                try:
                    sep = raw.encode("utf-8").decode("unicode_escape") or "\t"
                except (UnicodeDecodeError, ValueError):
                    sep = "\t"
                continue
            if line.startswith("#fields"):
                fields = line.split(sep)[1:]
                continue
            if line.startswith("#"):
                continue
            if not fields:
                continue
            cols = line.split(sep)
            if len(cols) < len(fields):
                continue
            row: Dict[str, str] = dict(zip(fields, cols))

            try:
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
                    dst_port = to_port(row.get("id.resp_p"))  # type: ignore[assignment]
                    proto = (row.get("proto") or "tcp").strip().lower()
                    bytes_sent = to_int(row.get("orig_bytes"), 0) or 0
                    bytes_received = to_int(row.get("resp_bytes"), 0) or 0

                events.append(
                    Event(
                        ts=ts,  # type: ignore[arg-type]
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
            except (ValueError, TypeError, KeyError, AttributeError, RecursionError, MemoryError):
                continue
    return events


def parse_zeek(path: str) -> List[Event]:
    """Parse a Zeek conn.log (tab-separated) into normalized events."""
    return _parse_zeek_file(path, source="zeek", is_dns=False)


def parse_zeek_dns(path: str) -> List[Event]:
    """Parse a Zeek dns.log into normalized DNS events (dst = query name)."""
    return _parse_zeek_file(path, source="zeek-dns", is_dns=True)
