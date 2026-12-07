"""JSON/JSONL telemetry ingest."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from .base import Event, parse_ts
from .csv_ingest import COLUMN_ALIASES


def _get_field(obj: Dict[str, Any], field: str) -> Any:
    """Try direct key, then aliases."""
    if field in obj:
        return obj[field]
    for alias in COLUMN_ALIASES.get(field, []):
        if alias in obj:
            return obj[alias]
        # case-insensitive
        for k, v in obj.items():
            if k.lower() == alias.lower():
                return v
    return None


def _coerce_int(v: Any) -> Optional[int]:
    if v is None or v == "" or v == "-":
        return None
    try:
        return int(v)
    except (ValueError, TypeError):
        return None


def _event_from_obj(obj: Dict[str, Any]) -> Event:
    ts = parse_ts(_get_field(obj, "ts"))
    src_ip = str(_get_field(obj, "src_ip") or "").strip()
    dst = str(_get_field(obj, "dst") or "").strip().lower()
    dst_port = _coerce_int(_get_field(obj, "dst_port"))
    proto = str(_get_field(obj, "proto") or "tcp").strip().lower()
    bytes_sent = _coerce_int(_get_field(obj, "bytes_sent")) or 0
    bytes_received = _coerce_int(_get_field(obj, "bytes_received")) or 0
    ua = _get_field(obj, "user_agent")
    if ua == "-":
        ua = None
    method = _get_field(obj, "method")
    if method == "-":
        method = None
    status_code = _coerce_int(_get_field(obj, "status_code"))
    return Event(
        ts=ts,
        src_ip=src_ip,
        dst=dst,
        dst_port=dst_port,
        proto=proto,
        bytes_sent=bytes_sent,
        bytes_received=bytes_received,
        user_agent=ua,
        method=method,
        status_code=status_code,
        source="json",
        raw=dict(obj),
    )


def parse_json(path: str) -> List[Event]:
    """Parse a JSON file (array or JSONL) into normalized events."""
    events: List[Event] = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        content = f.read().strip()
    if not content:
        return events

    # Try JSON array first
    try:
        data = json.loads(content)
        if isinstance(data, list):
            for obj in data:
                if isinstance(obj, dict):
                    events.append(_event_from_obj(obj))
            return events
        if isinstance(data, dict):
            # Could be {"events": [...]} or single event
            if "events" in data and isinstance(data["events"], list):
                for obj in data["events"]:
                    if isinstance(obj, dict):
                        events.append(_event_from_obj(obj))
                return events
            events.append(_event_from_obj(data))
            return events
    except json.JSONDecodeError:
        pass

    # JSONL fallback
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                events.append(_event_from_obj(obj))
        except json.JSONDecodeError:
            continue
    return events
