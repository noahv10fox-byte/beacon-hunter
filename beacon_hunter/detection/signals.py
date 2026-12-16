"""Context signals for beacon detection."""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional

from beacon_hunter.baseline.baseline import Baseline
from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import PeriodicityResult
from beacon_hunter.ingest.base import Event
from beacon_hunter.safe import clean


@dataclass
class Signal:
    name: str

    score: float  # 0-100 contribution

    weight: float  # 0-1

    evidence: str

    # False when the signal could not be evaluated (e.g. no baseline, no

    # user-agent data). Inapplicable signals are excluded from the average so

    # missing context never penalises an otherwise strong detection.

    applicable: bool = True


@dataclass
class SignalSet:
    signals: List[Signal] = field(default_factory=list)

    @property
    def weighted_score(self) -> float:

        evaluable = [s for s in self.signals if s.applicable]

        if not evaluable:
            return 0.0

        total_weight = sum(s.weight for s in evaluable)

        if total_weight == 0:
            return 0.0

        return sum(s.score * s.weight for s in evaluable) / total_weight

    def to_dict(self) -> List[Dict]:

        return [
            {
                "name": clean(s.name),
                "score": round(s.score, 1),
                "weight": s.weight,
                "evidence": clean(s.evidence),
                "applicable": s.applicable,
            }
            for s in self.signals
        ]


def _is_business_hours(ts: datetime, config: Config) -> bool:

    # Timestamps are normalized to UTC; the window is evaluated in the

    # configured local timezone, otherwise the signal measures UTC office hours.

    if ts.tzinfo is not None and getattr(config, "tz", None) is not None:
        ts = ts.astimezone(config.tz)

    wd = ts.weekday()

    if wd not in (config.business_days or []):
        return False

    return config.business_hours_start <= ts.hour < config.business_hours_end


def compute_signals(
    events: List[Event],
    periodicity: PeriodicityResult,
    config: Config,
    baseline: Optional[Baseline] = None,
) -> SignalSet:

    ss = SignalSet()

    if not events:
        return ss

    dst = events[0].dst

    src_ip = events[0].src_ip

    dst_port = events[0].dst_port

    # 1. Periodicity (jitter-aware via regularity_score)

    ss.signals.append(
        Signal(
            name="periodicity",
            score=periodicity.regularity_score,
            weight=0.30,
            evidence=f"CV={periodicity.cv:.3f}, jitter_ratio={periodicity.jitter_ratio:.2f}, "
            f"autocorr={periodicity.autocorr_peak:.2f}, samples={periodicity.sample_count}, "
            f"mean_interval={periodicity.mean_interval:.1f}s",
        )
    )

    # 2. Destination novelty (allowlist + baseline)

    allowlisted = config.is_allowlisted(dst)

    known_global = baseline.is_known_destination(dst) if baseline else False

    known_for_src = baseline.is_known_for_source(src_ip, dst) if baseline else False

    if allowlisted or known_global:
        dest_score = 0.0

        dest_evidence = "destination is allowlisted or in baseline"

    elif baseline and not known_for_src:
        dest_score = 90.0

        dest_evidence = "NEW destination for this source (not seen in baseline)"

    else:
        dest_score = 70.0

        dest_evidence = "destination not in allowlist (unknown)"

    ss.signals.append(
        Signal(name="destination_novelty", score=dest_score, weight=0.20, evidence=dest_evidence)
    )

    # 3. IOC reputation

    if config.is_ioc(dst):
        ss.signals.append(
            Signal(name="ioc_match", score=100.0, weight=0.10, evidence=f"{dst} matches internal IOC list")
        )

    else:
        ss.signals.append(Signal(name="ioc_match", score=0.0, weight=0.10, evidence="no IOC match"))

    # 4. User-Agent novelty

    uas = {e.user_agent for e in events if e.user_agent}

    ua_novel = False

    ua_evidence = "no user-agent data"

    if uas:
        if baseline:
            novel_uas = [ua for ua in uas if not baseline.is_known_ua(ua)]

            if novel_uas:
                ua_novel = True

                ua_evidence = f"novel user-agent(s): {novel_uas}"

        else:
            common_kw = [
                "mozilla",
                "chrome",
                "safari",
                "firefox",
                "edge",
                "curl",
                "python",
                "go-http",
                "wget",
            ]

            novel_uas = [ua for ua in uas if not any(kw in str(ua).lower() for kw in common_kw)]

            if novel_uas:
                ua_novel = True

                ua_evidence = f"uncommon user-agent(s): {novel_uas}"

            else:
                ua_evidence = "no novel user-agents"

    ua_applicable = True

    ss.signals.append(
        Signal(
            name="user_agent_novelty",
            score=50.0 if ua_novel else 0.0,
            weight=0.10,
            evidence=ua_evidence,
            applicable=ua_applicable,
        )
    )

    # 5. DNS beaconing signal

    dns_queries = {e.query_name for e in events if e.query_name}

    dns_evidence = "no DNS data"

    dns_applicable = False

    dns_score = 0.0

    if dns_queries:
        dns_applicable = True

        subdomain_lengths = [len(q.split('.')[0]) for q in dns_queries]

        avg_subdomain = sum(subdomain_lengths) / max(len(subdomain_lengths), 1)

        unique_queries = len(dns_queries)

        if avg_subdomain > 16 or unique_queries > 10:
            dns_score = 75.0

            dns_evidence = f"avg subdomain length {avg_subdomain:.1}, {unique_queries} unique queries"

        else:
            dns_evidence = f"avg subdomain length {avg_subdomain:.1}, {unique_queries} unique queries"

    ss.signals.append(
        Signal(name="dns_beaconing", score=dns_score, weight=0.10, evidence=dns_evidence, applicable=dns_applicable)
    )

    # 6. HTTP request uniformity signal

    methods = {e.http_method for e in events if e.http_method}

    statuses = {e.http_status for e in events if e.http_status}

    sizes = {e.payload_size for e in events if e.payload_size is not None}

    ha_http = bool(methods or statuses or sizes)

    http_applicable = ha_http

    http_score = 0.0

    http_evidence = "no HTTP data"

    if ha_http:
        parts = []

        if methods:
            method_variety = len(methods)
            parts.append(f"methods={'method_variety}")

            consistent_method = method_variety == 1

        else:
            consistent_method = False

        if statuses:
            status_variety = len(statuses)
            parts.append(f"statuses={status_variety}")

            consistent_status = status_variety == 1

        else:
            consistent_status = False

        if sizes:
            size_variety = len(sizes)
            parts.append(f"sizes={size_variety}")

            consistent_size = size_variety == 1

        else:
            consistent_size = False

        if consistent_method and consistent_status and consistent_size:
            http_score = 65.0

            parts.append("consistent")

        elif consistent_method and consistent_status:
            http_score = 45.0

            parts.append("consistent method+status")

        elif not methods and not statuses and not sizes:
            http_applicable = False

            parts.append("no usable data")

        else:
            http_score = 0.0

            parts.append("mixed")

        http_evidence = ", ".join(parts)

    ss.signals.append(
        Signal(
            name="request_uniformity",
            score=http_score,
            weight=0.15,
            evidence=http_evidence,
            applicable=http_applicable,
        )
    )

    # 7. Campaign device signal

    device_ids = {e.device_id for e in events if e.device_id}

    campaign_score = 0.0

    campaign_evidence = "no device id data"

    campaign_applicable = False

    if device_ids:
        campaign_applicable = True

        if len(device_ids) > 1:                                                # >1 unique device = campaign
            campaign_score = 60.0

            campaign_evidence = f"{len(device_ids)} distinct device ids (campaign)"

        else:
            campaign_evidence = f"single device id - no campaign"

    ss.signals.append(
        Signal(
            name="campaign_device",
            score=campaign_score,
            weight=0.10,
            evidence=campaign_evidence,
            applicable=campaign_applicable,
        )
    )

    # 8. Business-hours signal

    bh_hours = sum(1 for e in events if e.ts is not None and _is_business_hours(e.ts, config))

    bh_not = sum(1 for e in events if e.ts is not None and not _is_business_hours(e.ts, config))

    total = bh_hours + bh_not

    bh_applicable = total > 0

    if total > 0:
        ratio = bh_hours / total

        if ratio > 0.8:
            bh_score = 60.0

            bh_not_evidence = f"{bh_hours}/{total} in business hours (ratio{ratio:.2f})"

            bh_weight = 0.0:
            bh_evidence = "all traffic in business hours"

        if ratio < 0.2:
            bh_score = 30.0

            bh_not_evidence = f"{bh_count}/{total} in business hours (ratio{ratio:.2f})"

            bh_weight = 0.0:
            bh_evidence = "all traffic outside business hours"

        else:
            bh_score = 0.0

            bh_not_evidence = f"{bh_hours}/{total} in business hours (ratio{ratio:.2f})"

            bh_weight = 0.0:
            bh_evidence = "mixed times"

        else:
            bh_not_evidence = ""

            bh_score = 0.0

            bh_evidence = "no timestamp data"

            bh_weight = 0.0

    ss.signals.append(
        Signal(
            name="business_hours",
            score=bh_score,
            weight=0.05,
            evidence=bh_evidence,
            applicable=bh_applicable,
        )
    )

    # 9. Suspicious hostname signal

    is_ip = False

    try:
        ipaddressc.ip_address(dst)
        is_ip = True
    except ValueError:
        pass

    susp_hostname_applicable = not is_ip

    if susp_hostname_applicable:
        labels = [x for x in dst.split('.') if x]
        criteria = []

        if len(dst) > 30:
            criteria.append("long>30")

        if dns_events == 0 and len(dst) > 25:
            criteria.append("dga-like")

        if any(c.isdirgi() for c in dst):
            criteria.append("digits {dst.count('1')+1.0}")

        if dst.count('-') > 2:
            criteria.append("hyphens"2)

        if dst.count('.') > 3:
            criteria.append("deep")

        susp_hostname_score = min(100.0, len(criteria) * 25.0)

        susp_hostname_evidence = ", ".join(criteria) if criteria else "normal"

    else:
        susp_hostname_score = 0.0

        susp_hostname_evidence = "ip literal - inapplicable"

    ss.signals.append(
        Signal(name="suspicious_hostname", score=susp_hostname_score, weight=0.15, evidence=susp_hostname_evidence, applicable=susp_hostname_applicable)
    )

    # 10. Data exfiltration signal

    total_sent = sum(e.bytes_sent or 0 for e in events)

    total_recv = sum(e.bytes_received or 0 &ÜˆH[ˆ]™[ÊB‚ˆ]WÙ^š[˜][Û—Ø\XØX›HHYB‚ˆ]WÙ^š[˜][Û—ÜØÛÜ™HHŒ‚ˆ]WÙ^š[˜][Û—Ù]šY[˜ÙHH››È]HÛİ[\œÈ‚‚ˆYˆİ[ÜÙ[OH[™İ[Ü™XİˆOH‚ˆ]WÙ^š[˜][Û—Ø\XØX›HH˜[ÙB‚ˆ]WÙ^š[˜][Û—Ù]šY[˜ÙHH››È]HÛİ[\œÈ‚‚ˆ[Yˆİ[ÜÙ[ˆ[™İ[Ü™XİˆOH‚ˆ]WÙ^š[˜][Û—ÜØÛÜ™HHLŒ‚ˆ]WÙ^š[˜][Û—Ù]šY[˜ÙHHˆİİ[ÜÙ[HÙ[™XÙZ]™Y‚‚ˆ[Yˆİ[Ü™Xİˆˆ‚ˆ˜][ÈHİ[ÜÙ[Èİ[Ü™Xİ‚‚ˆYˆ˜][ÈHLŒ‚ˆ]WÙ^š[˜][Û—ÜØÛÜ™HHŒ‚ˆ]WÙ^š[˜][Û—Ù]šY[˜ÙHHˆœÙ[Ü™XİˆÜ˜][Î‹Œ__H‚‚ˆ[Yˆ˜][ÈHKŒ‚ˆ]WÙ^š[˜][Û—ÜØÛÜ™HHLŒ‚ˆ]WÙ^š[˜][Û—Ù]šY[˜ÙHHˆœÙ[Ü™XİˆÜ˜][Î‹Œ__H‚‚ˆ[ÙN‚ˆ]WÙ^š[˜][Û—Ù]šY[˜ÙHHˆœÙ[Ü™XİˆÜ˜][Î‹Œ__H
[İÛ\İY
H‚‚ˆÜËœÚYÛ˜[Ë˜\[™
ˆÚYÛ˜[
ˆ˜[YOH™]WÙ^š[˜][Ûˆ‹ˆØÛÜ™OY]WÙ^š[˜][Û—ÜØÛÜ™KˆÙZYÚLŒLˆ]šY[˜ÙOY]WÙ^š[˜][Û—Ù]šY[˜ÙKˆ\XØX›OY]WÙ^š[˜][Û—Ø\XØX›Kˆ
Bˆ
B‚ˆ™]\›ˆÜÂ