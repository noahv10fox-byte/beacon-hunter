"""CSV telemetry ingest."""

from __future__ import annotations

import csv
import math
from typing import Any, Dict, List, Optional

from .base import Event, parse_ts
from .io_utils import open_text

# Mapping of common CSV column names to normalized fields
# Column synonyms for common exports: generic proxies, Cloudflare/nginx,
# Palo Alto, Fortinet, AWS VPC Flow Logs and Zeek-as-CSV. Matching is
# case-insensitive and ignores surrounding whitespace.
COLUMN_ALIASES = {
    "ts": [
        "timestamp",
        "time",
        "datetime",
        "ts",
        "date",
        "event_time",
        "log_time",
        "eventtime",
        "start",
        "start_time",
        "@timestamp",
        "receive_time",
        "edge_start_timestamp",
        "edgestarttimestamp",
    ],
    "src_ip": [
        "src_ip",
        "source_ip",
        "src",
        "source",
        "client_ip",
        "client",
        "origin",
        "srcaddr",
        "source_address",
        "sourceaddress",
        "src_addr",
        "c_ip",
        "s_ip",
        "clientip",
        "client_addr",
    ],
    "dst": [
        "dst",
        "destination",
        "dest",
        "host",
        "domain",
        "url_host",
        "target",
        "remote",
        "query",
        "dstaddr",
        "destination_address",
        "destinationaddress",
        "dst_addr",
        "d_ip",
        "snihost",
        "sni",
        "cs_host",
        "http_host",
        "fqdn",
        "clientrequesthost",
        "server_name",
    ],
    "dst_port": [
        "dst_port",
        "port",
        "dest_port",
        "destination_port",
        "remote_port",
        "dstport",
        "destport",
        "d_port",
    ],
    "proto": ["proto", "protocol", "transport"],
    "bytes_sent": [
        "bytes_sent",
        "sent",
        "tx_bytes",
        "upload",
        "request_size",
        "bytes",
        "srcbytes",
        "cs_bytes",
        "sent_bytes",
    ],
    "bytes_received": [
        "bytes_received",
        "received",
        "rx_bytes",
        "download",
        "response_size",
        "size",
        "dstbytes",
        "sc_bytes",
        "received_bytes",
    ],
    "user_agent": [
        "user_agent",
        "ua",
        "agent",
        "useragent",
        "c_user_agent",
        "http_user_agent",
        "clientrequestuseragent",
    ],
    "method": ["method", "http_method", "request_method", "cs_method", "clientrequestmethod"],
    "status_code": [
        "status",
        "status_code",
        "response_code",
        "http_status",
        "sc_status",
        "edgeresponsestatus",
    ],
}


def _norm_header(value: str) -> str:
    """Normalize a header for matching: lowercase, spaces/dashes to underscores."""
    return "_".join(str(value or "").strip().lower().replace("-", " ").split())


_DELIMITER_CANDIDATES = ",;\t|"

# The stdlib default (128 KiB) aborts parsing on a single long cell such as a
# verbose user-agent or an embedded payload dump. Raise it, but keep a bound.
_MAX_CSV_FIELD = 1 << 20  # 1 MiB
try:  # pragma: no cover - depends on the platform C long width
    csv.field_size_limit(_MAX_CSV_FIELD)
except (OverflowError, ValueError):  # pragma: no cover
    pass

MAX_PORT = 65535


def to_int(value: Any, default: Optional[int] = None) -> Optional[int]:
    """Coerce a CSV cell to int, tolerating blanks, '-', and floats like '12.0'."""
    if value is None:
        return default
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    s = str(value).strip()
    if s in ("", "-", "null", "None", "none"):
        return default
    try:
        return int(s)
    except ValueError:
        try:
            f = float(s)
        except (ValueError, TypeError):
            return default
        if not math.isfinite(f):
            return default
        try:
            return int(f)
        except (ValueError, OverflowError):
            return default


def to_port(value: Any) -> Optional[int]:
    """Coerce to a valid TCP/UDP port, or None when out of range/invalid."""
    v = to_int(value)
    if v is None or v < 0 or v > MAX_PORT:
        return None
    return v


def _find_col(headers: List[str], field: str) -> Optional[str]:
    # Headers can contain None (trailing delimiters produce an unnamed column)
    # and human wording such as "Source address" or "Receive Time".
    normalized = [_norm_header(h) for h in headers]
    compact = [h.replace("_", "") for h in normalized]
    for alias in COLUMN_ALIASES.get(field, []):
        alias_l = alias.lower()
        if alias_l in normalized:
            return headers[normalized.index(alias_l)]
        alias_c = alias_l.replace("_", "")
        if alias_c in compact:
            return headers[compact.index(alias_c)]
    return None


def _clean(value: Any) -> Optional[str]:
    if value is None:
        return None
    s = str(value).strip()
    return None if s in ("", "-", "null", "None") else s


def event_from_row(
    row: Dict[str, Any], mapping: Dict[str, Optional[str]], source: str = "csv"
) -> Event:
    """Build an Event from a CSV/row dict using a resolved column mapping."""
    ts = parse_ts(row.get(mapping["ts"]) if mapping["ts"] else None)
    src_ip = (_clean(row.get(mapping["src_ip"])) or "") if mapping["src_ip"] else ""
    dst = (_clean(row.get(mapping["dst"])) or "").lower() if mapping["dst"] else ""
    dst_port = to_port(row.get(mapping["dst_port"]) if mapping["dst_port"] else None)
    proto = (_clean(row.get(mapping["proto"])) or "tcp").lower() if mapping["proto"] else "tcp"
    bytes_sent = to_int(row.get(mapping["bytes_sent"]) if mapping["bytes_sent"] else None, 0) or 0
    bytes_received = (
        to_int(row.get(mapping["bytes_received"]) if mapping["bytes_received"] else None, 0) or 0
    )
    user_agent = _clean(row.get(mapping["user_agent"])) if mapping["user_agent"] else None
    method = _clean(row.get(mapping["method"])) if mapping["method"] else None
    status_code = to_int(row.get(mapping["status_code"]) if mapping["status_code"] else None)
    return Event(
        ts=ts,  # type: ignore[arg-type]
        src_ip=src_ip,
        dst=dst,
        dst_port=dst_port,
        proto=proto,
        bytes_sent=bytes_sent,
        bytes_received=bytes_received,
        user_agent=user_agent,
        method=method,
        status_code=status_code,
        source=source,
        raw=dict(row),
    )


def _detect_delimiter(sample: str) -> str:
    """Detect the column delimiter, including space-separated exports (AWS VPC)."""
    first_line = next((line for line in sample.splitlines() if line.strip()), "")
    if not first_line:
        return ","
    # Trust the first delimiter that actually appears in the header line; this
    # avoids Sniffer picking a space inside a quoted CSV field.
    for delimiter in _DELIMITER_CANDIDATES:
        if delimiter in first_line:
            try:
                return csv.Sniffer().sniff(sample, delimiters=delimiter).delimiter
            except csv.Error:
                return delimiter
    if first_line.count(" ") >= 3:
        return " "
    return ","


def parse_csv(path: str, delimiter: Optional[str] = None) -> List[Event]:
    """Parse a CSV file into normalized events. Delimiter is auto-detected if None."""
    events: List[Event] = []
    try:
        with open_text(path, newline="") as f:
            sample = f.read(65536)
            f.seek(0)
            if delimiter is None:
                delimiter = _detect_delimiter(sample)
            reader = csv.DictReader(f, delimiter=delimiter)
            try:
                fieldnames = reader.fieldnames
            except (csv.Error, UnicodeError, OSError, EOFError, ValueError, TypeError):
                return events
            if not fieldnames:
                return events
            try:
                mapping = {field: _find_col(list(fieldnames), field) for field in COLUMN_ALIASES}
            except (ValueError, TypeError):
                return events
            try:
                for row in reader:
                    try:
                        events.append(event_from_row(row, mapping, source="csv"))
                    except (ValueError, TypeError):
                        continue
            except (
                csv.Error,
                UnicodeError,
                OSError,
                EOFError,
                ValueError,
                TypeError,
                RecursionError,
                MemoryError,
            ):
                # Truncated or corrupt input (e.g. a cut-off .gz or NUL bytes): keep what parsed.
                pass
    except (
        OSError,
        EOFError,
        UnicodeError,
        csv.Error,
        ValueError,
        TypeError,
        RecursionError,
        MemoryError,
    ):
        return events
    return events
