"""Normalized event model for Beacon Hunter."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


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
        return f"{self.src_ip}|{self.dst}|{port}|{self.proto.lower()}"

def parse_ts(value: Any) -> Optional[datetime]:
    """Parse a timestamp value into a UTC datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        # Support seconds or milliseconds
        val = float(value)
        if val > 1e12:  # ms
            val = val / 1000.0
        return datetime.fromtimestamp(val, tz=timezone.utc)
    if isinstance(value, str):
        s = value.strip()
        if not s or s == "-":
            return None
        # Try epoch
        try:
            return parse_ts(float(s))
        except ValueError:
            pass
        # ISO-like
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
        # fromisoformat fallback
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            return None
    return None


def normalize_events(events: List[Event]) -> List[Event]:
    """Filter invalid events and sort by timestamp."""
    clean = [e for e in events if e.ts is not None and e.src_ip and e.dst]
    clean.sort(key=lambda e: e.ts)
    return clean
