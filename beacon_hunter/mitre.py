"""Heuristic MITRE ATT&CK mapping for findings.

Beacon Hunter detects *behaviour* (regular callbacks), so the mapping is
deliberately conservative and documented as a hypothesis: a periodic callback
is modelled as C2 over an application-layer protocol (T1071), with DNS and
non-standard-port specialisations when the evidence supports them.

The mapping only annotates findings; it never changes scores.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Dict, List

ATTACK_URL = "https://attack.mitre.org/techniques/{}/"

#: Technique id -> official name.
TECHNIQUES: Dict[str, str] = {
    "T1071": "Application Layer Protocol",
    "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1071.004": "Application Layer Protocol: DNS",
    "T1571": "Non-Standard Port",
    "T1105": "Ingress Tool Transfer",
    "T1568.002": "Dynamic Resolution: Domain Generation Algorithms",
}

#: Ports that normally carry web protocols; used to select the T1071 sub-technique.
WEB_PORTS = frozenset({80, 443, 8000, 8080, 8443, 8888, 9443})


def _dedupe(ids: Iterable[str]) -> List[str]:
    seen: List[str] = []
    for i in ids:
        if i not in seen:
            seen.append(i)
    return seen


def _entry(technique_id: str) -> Dict[str, str]:
    return {
        "id": technique_id,
        "name": TECHNIQUES.get(technique_id, technique_id),
        "url": ATTACK_URL.format(technique_id),
    }


def techniques_for(finding) -> List[Dict[str, str]]:
    """Map a network :class:`~beacon_hunter.detection.scoring.Finding` to ATT&CK."""
    fired = {s.name for s in finding.signals.signals if s.score > 0}
    ids = ["T1071.001"] if finding.dst_port in WEB_PORTS else ["T1071"]
    if "unusual_port" in fired:
        ids.append("T1571")
    if "volume_anomaly" in fired:
        ids.append("T1105")
    return [_entry(i) for i in _dedupe(ids)]


def dns_techniques(finding) -> List[Dict[str, str]]:
    """Map a DNS :class:`~beacon_hunter.detection.dns_beacon.DnsFinding` to ATT&CK."""
    fired = set()
    for s in finding.signals:
        if isinstance(s, dict):
            try:
                if float(s.get("score") or 0) > 0:
                    fired.add(str(s.get("name")))
            except (TypeError, ValueError, OverflowError):
                continue
    ids = ["T1071.004"]
    if fired & {"high_entropy", "many_unique_subdomains"}:
        ids.append("T1568.002")
    return [_entry(i) for i in _dedupe(ids)]


def format_ids(techniques: List[Dict[str, str]]) -> str:
    """Compact 'T1071.001, T1571' rendering for tables and CSV."""
    return ", ".join(t["id"] for t in techniques)
