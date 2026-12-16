"""DNS beaconing detection: periodic DNS queries, long/high-entropy subdomains, DGA-like patterns."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, List

from publicsuffixlist import PublicSuffixList

from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import PeriodicityResult, analyze_periodicity
from beacon_hunter.ingest.base import Event

_PSL = PublicSuffixList()


@dataclass
class DnsFinding:
    """A DNS beaconing finding."""

    src_ip: str
    base_domain: str
    query_count: int
    unique_subdomains: int
    avg_subdomain_len: float
    max_entropy: float
    periodicity: PeriodicityResult
    score: float
    grade: str
    confidence: str
    signals: List[Dict] = field(default_factory=list)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _base_domain(qname: str) -> str:
    domain = (qname or "").lower().rstrip(".")
    return _PSL.privatesuffix(domain) or domain


def _subdomain(qname: str, base: str) -> str:
    q = (qname or "").lower().rstrip(".")
    b = base.lower()
    if q.endswith(b):
        return q[: len(q) - len(b)].rstrip(".")
    return q


def _grade(score: float) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def analyze_dns_events(events: List[Event], config: Config) -> List[DnsFinding]:
    """Detect DNS beaconing from a list of DNS query events (dst = queried domain)."""
    groups: Dict[str, Dict[str, List[Event]]] = defaultdict(lambda: defaultdict(list))
    for e in events:
        groups[e.src_ip][_base_domain(e.dst)].append(e)

    findings: List[DnsFinding] = []
    for src_ip, by_base in groups.items():
        for base, evs in by_base.items():
            if len(evs) < config.min_samples:
                continue
            periodicity = analyze_periodicity(
                evs,
                min_samples=config.min_samples,
                cv_threshold=config.periodicity_cv_threshold,
                jitter_tolerance=config.jitter_tolerance,
                jitter_min_ratio=config.jitter_min_ratio,
            )

            subdomains = [_subdomain(e.dst, base) for e in evs]
            unique_subs = len(set(subdomains))
            sub_lens = [len(s) for s in subdomains]
            avg_len = sum(sub_lens) / len(sub_lens) if sub_lens else 0.0
            entropies = [_shannon_entropy(s) for s in subdomains if s]
            max_ent = max(entropies) if entropies else 0.0

            signals: List[Dict] = []
            score = 0.0
            if periodicity.is_any_periodic:
                signals.append(
                    {
                        "name": "periodic_dns",
                        "score": 40,
                        "evidence": f"CV={periodicity.cv:.3f}, jitter_ratio={periodicity.jitter_ratio:.2f}",
                    }
                )
                score += 40
            if avg_len >= config.dns_long_subdomain_len:
                signals.append(
                    {
                        "name": "long_subdomain",
                        "score": 25,
                        "evidence": f"avg subdomain len {avg_len:.1f} >= {config.dns_long_subdomain_len}",
                    }
                )
                score += 25
            if max_ent >= config.dns_entropy_threshold:
                signals.append(
                    {
                        "name": "high_entropy",
                        "score": 20,
                        "evidence": f"max entropy {max_ent:.2f} >= {config.dns_entropy_threshold}",
                    }
                )
                score += 20
            if unique_subs >= config.dns_min_unique_subdomains:
                signals.append(
                    {
                        "name": "many_unique_subdomains",
                        "score": 25,
                        "evidence": f"{unique_subs} unique subdomains >= {config.dns_min_unique_subdomains}",
                    }
                )
                score += 25
            if len(evs) >= config.min_samples * 2:
                signals.append(
                    {"name": "high_query_volume", "score": 10, "evidence": f"{len(evs)} queries"}
                )
                score += 10
            if config.is_ioc(base):
                signals.append(
                    {
                        "name": "ioc_match",
                        "score": 30,
                        "evidence": f"{base} matches internal IOC list",
                    }
                )
                score += 30

            score = min(100.0, score)
            # Known-good destinations are dampened heavily
            if config.is_allowlisted(base):
                score *= 0.3

            # Confidence combines score, periodicity, DGA signals, and IOC
            has_periodic = periodicity.is_any_periodic
            has_dga = (
                avg_len >= config.dns_long_subdomain_len
                or max_ent >= config.dns_entropy_threshold
                or unique_subs >= config.dns_min_unique_subdomains
            )
            has_ioc = config.is_ioc(base)
            if (has_ioc and has_periodic) or (has_periodic and has_dga and score >= 80):
                confidence = "high"
            elif score >= 60 and (has_periodic or has_dga):
                confidence = "medium"
            else:
                confidence = "low"

            if score > 0 and signals:
                findings.append(
                    DnsFinding(
                        src_ip=src_ip,
                        base_domain=base,
                        query_count=len(evs),
                        unique_subdomains=unique_subs,
                        avg_subdomain_len=round(avg_len, 1),
                        max_entropy=round(max_ent, 2),
                        periodicity=periodicity,
                        score=round(score, 1),
                        grade=_grade(score),
                        confidence=confidence,
                        signals=signals,
                    )
                )

    findings.sort(key=lambda f: f.score, reverse=True)
    return findings
