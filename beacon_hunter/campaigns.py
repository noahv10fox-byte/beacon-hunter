"""Correlate findings that share destination infrastructure into campaigns.

A campaign is a destination contacted periodically by several distinct
sources. Grouping is exact by default (one destination string per group);
``relax`` folds IPv4 addresses into their /24, IPv6 addresses into their
/64 and hostnames into their parent domain, so an operator rotating
endpoints inside the same range still appears as one campaign.
"""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from statistics import median
from typing import Dict, List, Optional

from beacon_hunter.detection.scoring import Finding
from beacon_hunter.mitre import format_ids, techniques_for
from beacon_hunter.safe import clean
from beacon_hunter.suppress import fingerprint_of


def destination_key(dst: str, relax: bool = False) -> str:
    """Return the grouping key for a destination, safe for untrusted input."""
    host = (dst or "").strip().strip("[]").lower()
    if host.startswith("*."):
        host = host[2:]
    host = host.rstrip(".")
    if not host:
        return "(unknown)"
    try:
        address = ip_address(host)
    except ValueError:
        if not relax:
            return host
        labels = [label for label in host.split(".") if label]
        if len(labels) < 2:
            return host
        # Avoid collapsing unrelated hosts under a bare public suffix such as
        # "co.uk" or "com.au": keep an extra label when the penultimate label
        # is a known second-level component.
        second_level = {"co", "com", "org", "net", "gov", "ac", "edu", "ltd", "plc"}
        if len(labels) >= 3 and labels[-2].lower() in second_level:
            return ".".join(labels[-3:])
        return ".".join(labels[-2:])
    if not relax:
        return str(address)
    prefix = 24 if address.version == 4 else 64
    return str(ip_network(f"{address}/{prefix}", strict=False))


@dataclass
class Campaign:
    """A destination (or relaxed range) shared by several sources."""

    key: str
    findings: List[Finding]

    @property
    def hosts(self) -> List[str]:
        return sorted({clean(f.src_ip) for f in self.findings})

    @property
    def max_score(self) -> float:
        return max(f.score for f in self.findings)

    @property
    def avg_score(self) -> float:
        return sum(f.score for f in self.findings) / len(self.findings)

    @property
    def confidence(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for finding in self.findings:
            counts[finding.confidence] = counts.get(finding.confidence, 0) + 1
        return counts

    @property
    def ports(self) -> List[int]:
        return sorted({f.dst_port for f in self.findings if f.dst_port is not None})

    @property
    def interval_seconds(self) -> Optional[float]:
        intervals = [
            f.periodicity.mean_interval for f in self.findings if f.periodicity.mean_interval > 0
        ]
        return round(median(intervals), 1) if intervals else None

    @property
    def periodic(self) -> bool:
        return any(f.periodicity.is_periodic for f in self.findings)

    @property
    def jittered(self) -> bool:
        return any(f.periodicity.is_jittered for f in self.findings)

    @property
    def techniques(self) -> List[str]:
        found: List[str] = []
        for finding in self.findings:
            for technique_id in format_ids(techniques_for(finding)).split(", "):
                if technique_id and technique_id not in found:
                    found.append(technique_id)
        return found

    def to_dict(self) -> Dict:
        return {
            "destination": clean(self.key),
            "hosts": self.hosts,
            "host_count": len(self.hosts),
            "finding_count": len(self.findings),
            "max_score": round(self.max_score, 1),
            "avg_score": round(self.avg_score, 1),
            "confidence": self.confidence,
            "ports": self.ports,
            "interval_seconds": self.interval_seconds,
            "periodic": self.periodic,
            "jittered": self.jittered,
            "mitre": self.techniques,
            "fingerprints": sorted(fingerprint_of(f) for f in self.findings),
        }


def build_campaigns(
    findings: List[Finding], min_hosts: int = 2, relax: bool = False
) -> List[Campaign]:
    """Group findings by destination and keep groups seen from enough hosts."""
    groups: Dict[str, List[Finding]] = {}
    for finding in findings:
        groups.setdefault(destination_key(finding.dst, relax), []).append(finding)

    threshold = max(1, int(min_hosts))
    campaigns = [
        Campaign(key, sorted(group, key=lambda f: f.score, reverse=True))
        for key, group in groups.items()
    ]
    campaigns = [campaign for campaign in campaigns if len(campaign.hosts) >= threshold]
    campaigns.sort(key=lambda campaign: (-campaign.max_score, -len(campaign.hosts), campaign.key))
    return campaigns
