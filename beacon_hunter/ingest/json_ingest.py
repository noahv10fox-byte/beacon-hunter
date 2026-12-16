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


def _get_field(obj: Dict[str, Any], field: str, lower: Optional[Dict[str, Any]] = None) -> Any:
    """Try the canonical key, then aliases (exact, then case-insensitive)."""
    if field in obj:
        return obj[field]
    for alias in COLUMN_ALIASES.get(field, []):
        if alias in obj:
            return obj[alias]
    # Case-insensitive fallback on a precomputed lowercase map avoids an
    # O(fields x keys) scan of the object for every field.
    if lower is None:
        lower = {str(k).lower(): v for k, v in obj.items()}
    for alias in COLUMN_ALIASES.get(field, []):
        hit = lower.get(alias.lower())
        if hit is not None:
            return hit
    return None


def _coerce_int(v: Any) -> Optional[int]:
    return to_int(v)


def _as_text(value: Any) -> str:
    """Coerce an untrusted JSON value to a usable single-line string."""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    # Objects/lists/booleans are not valid host names.
    return ""


def _event_from_obj(obj: Dict[str, Any]) -> Event:
    lower = {str(k).lower(): v for k, v in obj.items()}
    get = lambda field: _get_field(obj, field, lower)  # noqa: E731
    ts = parse_ts(get("ts"))
    src_ip = _as_text(get("src_ip"))
    dst = _as_text(get("dst")).lower()
    dst_port = to_port(get("dst_port"))
    proto = _as_text(get("proto")).lower() or "tcp"
    bytes_sent = _coerce_int(get("bytes_sent")) or 0
    bytes_received = _coerce_int(get("bytes_received")) or 0
    ua = get("user_agent")
    if ua is None:
        ua = None
    elif isinstance(ua, str):
        ua = ua.strip()
        if ua == "-":
            ua = None
    else:
        ua = _as_text(ua)
        if ua in ("", "-"):
            ua = None
    method = get("method")
    if method == "-":
        method = None
    status_code = _coerce_int(get("status_code"))
    return Event(
        ts=ts,  # type: ignore[arg-type]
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
                    try:
                        events.append(_event_from_obj(obj))
                    except (
                        ValueError,
                        TypeError,
                        KeyError,
                        AttributeError,
                        RecursionError,
                        MemoryError,
                    ):
                        continue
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
        except (json.JSONDecodeError, ValueError, TypeError, RecursionError, MemoryError):
            # Deeply nested/huge documents: fall back to line-oriented parsing.
            return parse_jsonl(path)
        if isinstance(data, list):
            for obj in data:
                if isinstance(obj, dict):
                    try:
                        events.append(_event_from_obj(obj))
                    except (
                        ValueError,
                        TypeError,
                        KeyError,
                        AttributeError,
                        RecursionError,
                        MemoryError,
                    ):
                        continue
            return events
        if isinstance(data, dict):
            if "events" in data and isinstance(data["events"], list):
                for obj in data["events"]:
                    if isinstance(obj, dict):
                        try:
                            events.append(_event_from_obj(obj))
                        except (
                            ValueError,
                            TypeError,
                            KeyError,
                            AttributeError,
                            RecursionError,
                            MemoryError,
                        ):
                            continue
                return events
            try:
                events.append(_event_from_obj(data))
            except (ValueError, TypeError, KeyError, AttributeError, RecursionError, MemoryError):
                pass
            return events

    # Large file or JSONL: stream it. (A multi-GB JSON array cannot be streamed
    # with the stdlib parser, so it is reported as unparseable rather than
    # exhausting memory.)
    return parse_jsonl(path)
