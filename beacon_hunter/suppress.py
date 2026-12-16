"""Stable finding fingerprints and suppression ("acknowledged") files.

A SOC analyst who has triaged a beacon does not want to see it again on every
run. Findings are identified by a fingerprint of the flow they describe, which
is deliberately *not* derived from the score: the same flow stays the same
fingerprint even as tuning changes the score, so suppress entries keep working.

The fingerprint format matches SARIF ``partialFingerprints`` so a suppression
list can be built from a SARIF report or from the JSON report's
``fingerprint`` field.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Set

FINGERPRINT_KEY = "beaconHunter/v1"


def finding_fingerprint(src_ip: str, dst: str, dst_port: Any, proto: str) -> str:
    """Return the stable 16-hex-character fingerprint for a flow."""
    raw = f"{src_ip}|{dst}|{dst_port}|{proto}".encode("utf-8", "replace")
    return hashlib.sha256(raw).hexdigest()[:16]


def fingerprint_of(finding) -> str:
    """Fingerprint a Finding-like object (network or DNS)."""
    return finding_fingerprint(
        getattr(finding, "src_ip", ""),
        getattr(finding, "dst", getattr(finding, "base_domain", "")),
        getattr(finding, "dst_port", None),
        getattr(finding, "proto", "dns"),
    )


def load_suppressions(path: str) -> Set[str]:
    """Load accepted findings from a JSON file.

    Accepted shapes::

        ["a1b2c3d4e5f60718", ...]
        {"suppressed": ["a1b2...", {"fingerprint": "a1b2...", "reason": "..."}]}
        {"noise": {"a1b2...": "reason"}}

    Raises ``ValueError`` with a readable message on malformed input.
    """
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"could not read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} is not valid JSON: {exc}") from exc

    entries: Iterable[Any]
    if isinstance(data, list):
        entries = data
    elif isinstance(data, dict):
        entries = data.get("suppressed") or data.get("noise") or data.get("accepted") or []
        if isinstance(entries, dict):
            entries = list(entries.keys())
        if not isinstance(entries, list):
            raise ValueError(f"{path}: 'suppressed' must be a list or an object")
    else:
        raise ValueError(f"{path}: expected a list or an object at the top level")

    out: Set[str] = set()
    for item in entries:
        value = item.get("fingerprint") or item.get("id") if isinstance(item, dict) else item
        if not isinstance(value, str):
            continue
        value = value.strip().lower()
        if value:
            out.add(value)
    if not out and entries:
        raise ValueError(f"{path}: no usable fingerprints found")
    return out


def is_suppressed(finding, suppressed: Set[str]) -> bool:
    if not suppressed:
        return False
    return fingerprint_of(finding) in suppressed
