"""Configuration loading and defaults for Beacon Hunter."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import timedelta, timezone, tzinfo
from pathlib import Path
from typing import Any, List, Optional

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


def resolve_timezone(name: str) -> tzinfo:
    """Resolve an IANA name or fixed offset into a tzinfo (UTC on failure).

    ``zoneinfo`` needs the system tz database; on Windows we ship ``tzdata``.
    A fixed offset like ``+02:00`` works everywhere and never raises.
    """
    candidate = (name or "").strip()
    if not candidate or candidate.upper() in {"UTC", "Z", "GMT"}:
        return timezone.utc
    try:  # pragma: no cover - depends on the platform tz database
        from zoneinfo import ZoneInfo

        return ZoneInfo(candidate)
    except Exception:
        pass
    match = re.fullmatch(r"([+-])(\d{1,2})(?::?(\d{2}))?", candidate)
    if match:
        sign, hours, minutes = match.groups()
        delta = timedelta(hours=int(hours), minutes=int(minutes or 0))
        return timezone(-delta if sign == "-" else delta)
    return timezone.utc


@dataclass
class Config:
    # Scoring / gating
    min_score: int = 70

    # Allowlist: known-good destinations (exact or *.suffix)
    allowlist: List[str] = field(default_factory=list)

    # Internal IOC reputation lists (raise confidence when matched)
    ioc_domains: List[str] = field(default_factory=list)
    ioc_ips: List[str] = field(default_factory=list)

    # Baseline
    baseline_window_days: int = 7

    # Detection tuning
    min_samples: int = 5
    periodicity_cv_threshold: float = 0.20  # CV below this = strongly periodic
    jitter_tolerance: float = 0.20  # +/-20% interval jitter still counts as periodic
    jitter_min_ratio: float = 0.7  # at least 70% of intervals within tolerance
    volume_anomaly_ratio: float = 3.0  # ratio vs baseline to flag volume anomaly

    # Port context
    unusual_ports: List[int] = field(default_factory=lambda: [4444, 1337, 8080, 8443, 9001, 9090, 3389, 5900])
    common_ports: List[int] = field(
        default_factory=lambda: [80, 443, 53, 22, 25, 587, 993, 995, 123, 389, 636, 445, 139]
    )

    # Business-hours window used for the time-window signal. Timestamps are
    # stored in UTC; this timezone decides what "local hours" means.
    # Accepts an IANA name (Europe/Madrid), a fixed offset (+02:00), or UTC.
    timezone: str = "UTC"
    business_hours_start: int = 8
    business_hours_end: int = 18
    business_days: List[int] = field(default_factory=lambda: [0, 1, 2, 3, 4])  # Mon-Fri (0=Mon)

    # Resolved tzinfo for `timezone` (not a config key).
    tz: Any = field(default=None, repr=False, compare=False)

    # DNS beaconing
    dns_long_subdomain_len: int = 30
    dns_entropy_threshold: float = 3.5
    dns_min_unique_subdomains: int = 10

    # Streaming
    stream_poll_seconds: float = 2.0
    stream_window_seconds: int = 3600  # rolling window

    output_format: str = "table"
    output_file: Optional[str] = None

    def __post_init__(self) -> None:
        """Coerce obviously-wrong scalar types from YAML (e.g. quoted numbers)."""
        self.tz = resolve_timezone(self.timezone if isinstance(self.timezone, str) else "UTC")
        int_fields = (
            "min_score",
            "baseline_window_days",
            "min_samples",
            "business_hours_start",
            "business_hours_end",
            "dns_long_subdomain_len",
            "dns_min_unique_subdomains",
            "stream_window_seconds",
        )
        float_fields = (
            "periodicity_cv_threshold",
            "jitter_tolerance",
            "jitter_min_ratio",
            "volume_anomaly_ratio",
            "dns_entropy_threshold",
            "stream_poll_seconds",
        )
        for name in int_fields:
            val = getattr(self, name)
            if isinstance(val, str):
                try:
                    setattr(self, name, int(float(val)))
                except (ValueError, TypeError):
                    pass
        for name in float_fields:
            val = getattr(self, name)
            if isinstance(val, str):
                try:
                    setattr(self, name, float(val))
                except (ValueError, TypeError):
                    pass
        # Normalize port lists to ints if they came in as strings
        for name in ("unusual_ports", "common_ports", "business_days"):
            val = getattr(self, name)
            if isinstance(val, (list, tuple)):
                coerced = []
                for item in val:
                    try:
                        coerced.append(int(item))
                    except (ValueError, TypeError):
                        coerced.append(item)
                setattr(self, name, coerced)

    @classmethod
    def from_file(cls, path: str) -> "Config":
        if yaml is None:
            raise RuntimeError("PyYAML is required to load config files")
        p = Path(path)
        if not p.exists():
            return cls()
        try:
            with p.open("r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
        except yaml.YAMLError as exc:  # pragma: no cover - depends on PyYAML
            raise ValueError(f"Invalid YAML config {path}: {exc}") from exc
        if not isinstance(data, dict):
            # A list/scalar config is invalid; fall back to defaults instead of crashing.
            return cls()
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})

    @classmethod
    def load(cls, path: Optional[str] = None) -> "Config":
        candidates = [path] if path else []
        candidates += ["beacon-hunter.yaml", "beacon_hunter.yaml", ".beacon-hunter.yaml"]
        for c in candidates:
            if c and Path(c).exists():
                return cls.from_file(c)
        return cls()

    @staticmethod
    def _ip_in_cidr(value: str, pattern: str) -> Optional[bool]:
        """True/False for a CIDR pattern, or None if either side is not an IP/CIDR."""
        if "/" not in pattern:
            return None
        try:
            network = ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return None
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return None
        if ip.version != network.version:
            return False
        return ip in network

    def _matches_pattern(self, value: str, patterns: List[str]) -> bool:
        v = (value or "").lower()
        for pattern in patterns:
            p = pattern.lower().strip()
            if not p:
                continue
            if "/" in p:
                # CIDR allowlist / IOC entries (e.g. 10.0.0.0/8).
                if self._ip_in_cidr(v, p):
                    return True
                continue
            if p.startswith("*."):
                if v.endswith(p[1:]) or v == p[2:]:
                    return True
            elif p == v:
                return True
        return False

    def is_allowlisted(self, dst: str) -> bool:
        return self._matches_pattern(dst, self.allowlist)

    def is_ioc(self, dst: str) -> bool:
        return self._matches_pattern(dst, self.ioc_domains) or self._matches_pattern(dst, self.ioc_ips)
