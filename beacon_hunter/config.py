"""Configuration loading and defaults for Beacon Hunter."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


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
    jitter_tolerance: float = 0.20          # +/-20% interval jitter still counts as periodic
    jitter_min_ratio: float = 0.7            # at least 70% of intervals within tolerance
    volume_anomaly_ratio: float = 3.0        # ratio vs baseline to flag volume anomaly

    # Port context
    unusual_ports: List[int] = field(default_factory=lambda: [4444, 1337, 8080, 8443, 9001, 9090, 3389, 5900])
    common_ports: List[int] = field(default_factory=lambda: [80, 443, 53, 22, 25, 587, 993, 995, 123, 389, 636, 445, 139])

    # Business-hours window (local time hours) used for time-window signal
    business_hours_start: int = 8
    business_hours_end: int = 18
    business_days: List[int] = field(default_factory=lambda: [0, 1, 2, 3, 4])  # Mon-Fri (0=Mon)

    # DNS beaconing
    dns_long_subdomain_len: int = 30
    dns_entropy_threshold: float = 3.5
    dns_min_unique_subdomains: int = 10

    # Streaming
    stream_poll_seconds: float = 2.0
    stream_window_seconds: int = 3600  # rolling window

    output_format: str = "table"
    output_file: Optional[str] = None

    @classmethod
    def from_file(cls, path: str) -> "Config":
        if yaml is None:
            raise RuntimeError("PyYAML is required to load config files")
        p = Path(path)
        if not p.exists():
            return cls()
        with p.open("r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})

    @classmethod
    def load(cls, path: Optional[str] = None) -> "Config":
        candidates = [path] if path else []
        candidates += ["beacon-hunter.yaml", "beacon_hunter.yaml", ".beacon-hunter.yaml"]
        for c in candidates:
            if c and Path(c).exists():
                return cls.from_file(c)
        return cls()

    def _matches_pattern(self, value: str, patterns: List[str]) -> bool:
        v = (value or "").lower()
        for pattern in patterns:
            p = pattern.lower().strip()
            if not p:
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
