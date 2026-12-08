"""Normalized event model for Beacon Hunter."""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

# datetime supports years 1..9999; these are the epoch bounds (seconds).
_MIN_EPOCH = -62135596800.0  # 0001-01-01T00:00:00Z
_MAX_EPOCH = 253402300799.0  # 9999-12-31T23:59:59Z


@dataclass
class Event:
    """Normalized network telemetry event."""

    ts: datetime
    src_ip: str
    dst: str  # destination host/ip/domain (normalized)
    dst_port: Optional[int] = None
    proto: str = "tcp"
    bytes_sent: int = 0
    bytes_received: int = 0
    user_agent: Optional[str] = None
    method: Optional[str] = None
    status_code: Optional[int] = None
    source: str = "unknown"
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def ts_epoch(self) -> float:
        return self.ts.timestamp()

    @property
    def group_key(self) -> str:
        port = self.dst_port if self.dst_port is not None else 0
        proto = (self.proto or "tcp").lower()
        return f"{self.src_ip}|{self.dst}|{port}|{proto}"


def _from_epoch(value: float) -> Optional[datetime]:
    """Convert an epoch (seconds or milliseconds) to a UTC datetime, safely."""
    try:
        val = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(val):
        return None
    # Heuristic: values beyond ~year 33658 in seconds are treated as milliseconds.
    if val > 1e12:
        val = val / 1000.0
    if val < _MIN_EPOCH or val > _MAX_EPOCH:
        return None
    try:
        return datetime.fromtimestamp(val, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def parse_ts(value: Any) -> Optional[datetime]:
    """Parse a timestamp value into a UTC datetime. Returns None when unparseable."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return _from_epoch(value)
    if isinstance(value, str):
        s = value.strip()
        if not s or s == "-":
            return None
        # Try epoch only when the string is a finite number.
        try:
            f = float(s)
        except ValueError:
            f = None
        if f is not None and math.isfinite(f):
            return _from_epoch(f)
        # ISO-like: fromisoformat is implemented in C and handles almost every
        # timestamp we see, so try it before the (much slower) strptime loop.
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        try:
            dt = datetime.fromisoformat(iso)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            pass
        for fmt in (
            "%Y-%m-%dT%H:%M:%S.%fZ",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S.%f%z",
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M:%S.%f",
            "%d/%b/%Y:%H:%M:%S %z",
        ):
            try:
                dt = datetime.strptime(s, fmt)
                return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        return None
    return None


def canonical_host(value: Any) -> str:
    """Canonicalize a host/IP so one peer never splits into two groups.

    IPv6 forms such as ``2001:DB8::1`` and ``2001:db8:0:0::1`` are the same
    peer; without canonicalization a single beacon becomes two weak findings.
    """
    text = str(value or "").strip()
    if not text:
        return ""
    # Accept bracket notation with an optional port: [2001:db8::1]:443
    if text.startswith("["):
        end = text.find("]")
        if end > 0:
            text = text[1:end]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text.lower()


def normalize_events(events: List[Event]) -> List[Event]:
    """Canonicalize hosts, filter invalid events and sort by timestamp."""
    clean = []
    for e in events:
        if e.ts is None:
            continue
        e.src_ip = canonical_host(e.src_ip)
        e.dst = canonical_host(e.dst)
        if not e.src_ip or not e.dst:
            continue
        clean.append(e)
    clean.sort(key=lambda e: e.ts)
    return clean
