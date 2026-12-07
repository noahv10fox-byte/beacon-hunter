"""JSON/JSONL telemetry ingest."""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

from .base import Event, parse_ts
from .csv_ingest import COLUMN_ALIASES, to_int, to_port
from .io_utils import open_text

# Refuse to load a whole-file JSON document larger than this into memory.
MAX_JSON_BYTES = 256 * 1024 * 1024  # 256 MiB
# Skip individual JSONL lines larger than this (defends against a single huge line).
MAX_LINE_BYTES = 8 * 1024 * 1024  # 8 MiB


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
    return to_int(v)


def _event_from_obj(obj: Dict[str, Any]) -> Event:
    ts = parse_ts(_get_field(obj, "ts"))
    src_ip = str(_get_field(obj, "src_ip") or "").strip()
    dst = str(_get_field(obj, "dst") or "").strip().lower()
    dst_port = to_port(_get_field(obj, "dst_port"))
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
        raw=obj if len(obj) <= 64 else {},
    )


def parse_jsonl(path: str) -> List[Event]:
    """Stream a JSONL file (one JSON object per line) into events.

    Lines that are blank, too large, invalid JSON, or not objects are skipped.
    """
    events: List[Event] = []
    try:
        with open_text(path) as f:
            for line in f:
                if len(line) > MAX_LINE_BYTES:
                    continue
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except (json.JSONDecodeError, RecursionError):
                    continue
                if isinstance(obj, dict):
                    events.append(_event_from_obj(obj))
    except (OSError, EOFError, UnicodeError):
        # Truncated/corrupt file: keep the events parsed so far.
        pass
    return events


def parse_json(path: str) -> List[Event]:
    """Parse a JSON file (array, wrapper object, single event, or JSONL)."""
    events: List[Event] = []
    try:
        size = os.path.getsize(path)
    except OSError:
        return events

    # For files small enough, try whole-document JSON (array / object / wrapper).
    if size <= MAX_JSON_BYTES:
        try:
            with open_text(path) as f:
                # Cap decompressed size too (guards against gzip bombs).
                content = f.read(MAX_JSON_BYTES + 1)
        except (OSError, EOFError, UnicodeError):
            return events
        if len(content) > MAX_JSON_BYTES:
            return parse_jsonl(path)
        content = content.strip()
        if not content:
            return events
        try:
            data = json.loads(content)
        except (json.JSONDecodeError, RecursionError, MemoryError):
            # Deeply nested/huge documents: fall back to line-oriented parsing.
            return parse_jsonl(path)
        if isinstance(data, list):
            for obj in data:
                if isinstance(obj, dict):
                    events.append(_event_from_obj(obj))
            return events
        if isinstance(data, dict):
            if "events" in data and isinstance(data["events"], list):
                for obj in data["events"]:
                    if isinstance(obj, dict):
                        events.append(_event_from_obj(obj))
                return events
            events.append(_event_from_obj(data))
            return events

    # Large file or JSONL: stream it. (A multi-GB JSON array cannot be streamed
    # with the stdlib parser, so it is reported as unparseable rather than
    # exhausting memory.)
    return parse_jsonl(path)
