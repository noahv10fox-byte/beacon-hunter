"""Context signals for beacon detection."""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass, field
from datetime import datetime

from beacon_hunter.baseline.baseline import Baseline
from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import PeriodicityResult, segment_sessions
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
    signals: list[Signal] = field(default_factory=list)

    @property
    def weighted_score(self) -> float:

        evaluable = [s for s in self.signals if s.applicable]

        if not evaluable:
            return 0.0

        total_weight = sum(s.weight for s in evaluable)

        if total_weight == 0:
            return 0.0

        return sum(s.score * s.weight for s in evaluable) / total_weight

    def to_dict(self) -> list[dict[str, object]]:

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
    events: list[Event],
    periodicity: PeriodicityResult,
    config: Config,
    baseline: Baseline | None = None,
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
            Signal(
                name="ioc_match",
                score=100.0,
                weight=0.10,
                evidence=f"{dst} matches internal IOC list",
            )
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
                ua_evidence = "user-agent(s) look common"

    ss.signals.append(
        Signal(
            name="user_agent_novelty",
            score=70.0 if ua_novel else 0.0,
            weight=0.08,
            evidence=ua_evidence,
            applicable=bool(uas),
        )
    )

    # 5. Unusual port

    port_unusual = False

    port_evidence = "port not evaluated"

    if dst_port is not None:
        if dst_port in config.unusual_ports:
            port_unusual = True

            port_evidence = f"port {dst_port} is in unusual-ports list"

        elif dst_port not in config.common_ports and dst_port > 1024:
            port_unusual = True

            port_evidence = f"port {dst_port} is non-standard (>1024, not common)"

        else:
            port_evidence = f"port {dst_port} is common/standard"

    ss.signals.append(
        Signal(
            name="unusual_port",
            score=60.0 if port_unusual else 0.0,
            weight=0.08,
            evidence=port_evidence,
        )
    )

    # 6. Volume anomaly

    total_bytes = sum(e.bytes_sent + e.bytes_received for e in events)

    avg_bytes = total_bytes / len(events) if events else 0

    vol_anomaly = False

    vol_evidence = f"avg {avg_bytes:.0f} bytes/event"

    volume_applicable = False

    if baseline:
        typical = baseline.typical_volume_for(dst)

        if typical is not None and typical > 0:
            volume_applicable = True

            try:
                anomaly_ratio = float(config.volume_anomaly_ratio)

            except (TypeError, ValueError, OverflowError):
                anomaly_ratio = 3.0

            if not (anomaly_ratio > 0):
                anomaly_ratio = 3.0

            ratio = avg_bytes / typical

            if ratio > anomaly_ratio or ratio < (1.0 / anomaly_ratio):
                vol_anomaly = True

                vol_evidence = f"volume ratio {ratio:.2f}x vs baseline (typical {typical:.0f})"

            else:
                vol_evidence = f"volume ratio {ratio:.2f}x vs baseline (normal)"

    ss.signals.append(
        Signal(
            name="volume_anomaly",
            score=50.0 if vol_anomaly else 0.0,
            weight=0.07,
            evidence=vol_evidence,
            applicable=volume_applicable,
        )
    )

    # 7. Interval deviation from baseline

    interval_deviation = False

    interval_evidence = "no baseline interval"

    interval_applicable = False

    if baseline:
        typical_interval = baseline.typical_interval_for(dst)

        if typical_interval is not None and typical_interval > 0:
            interval_applicable = True

            ratio = periodicity.mean_interval / typical_interval

            if ratio > 2.0 or ratio < 0.5:
                interval_deviation = True

                interval_evidence = (
                    f"interval {periodicity.mean_interval:.1f}s vs baseline "
                    f"{typical_interval:.1f}s (ratio {ratio:.2f})"
                )

            else:
                interval_evidence = (
                    f"interval {periodicity.mean_interval:.1f}s vs baseline "
                    f"{typical_interval:.1f}s (normal)"
                )

    ss.signals.append(
        Signal(
            name="interval_deviation",
            score=40.0 if interval_deviation else 0.0,
            weight=0.07,
            evidence=interval_evidence,
            applicable=interval_applicable,
        )
    )

    # 8. Burst-then-silence

    burst = False

    burst_evidence = "no burst pattern"

    if len(events) >= 6:
        intervals = periodicity.intervals

        if intervals:
            short = [iv for iv in intervals if iv < periodicity.mean_interval * 0.5]

            long_ones = [iv for iv in intervals if iv > periodicity.mean_interval * 2.0]

            if len(short) >= 3 and len(long_ones) >= 1:
                burst = True

                burst_evidence = (
                    f"burst pattern: {len(short)} short + {len(long_ones)} long intervals"
                )

    ss.signals.append(
        Signal(
            name="burst_pattern", score=50.0 if burst else 0.0, weight=0.05, evidence=burst_evidence
        )
    )

    # 9. Small payload

    small_beacon = avg_bytes > 0 and avg_bytes < 500

    small_evidence = (
        f"small payload avg {avg_bytes:.0f} bytes/event (beacon-like)"
        if small_beacon
        else f"avg {avg_bytes:.0f} bytes/event"
    )

    ss.signals.append(
        Signal(
            name="small_payload",
            score=30.0 if small_beacon else 0.0,
            weight=0.05,
            evidence=small_evidence,
        )
    )

    # 10b. Request/response uniformity: scripted beacons repeat the same

    # method, status code and payload size, while legitimate telemetry varies.

    methods = [str(e.method) for e in events if e.method]

    statuses = [e.status_code for e in events if e.status_code is not None]

    uniformity_applicable = bool(methods or statuses)

    uniformity_score = 0.0

    uniformity_evidence = "no HTTP method/status data"

    if uniformity_applicable:
        components = []

        if methods:
            distinct_methods = len(set(methods))

            if distinct_methods <= 1:
                components.append(100.0)

                method_ev = f"single method ({methods[0]})"

            elif distinct_methods <= 2:
                components.append(40.0)

                method_ev = f"{distinct_methods} distinct methods"

            else:
                components.append(0.0)

                method_ev = f"{distinct_methods} distinct methods (varied)"

        else:
            method_ev = "no method data"

        if statuses:
            distinct_statuses = len(set(statuses))

            if distinct_statuses <= 1:
                components.append(100.0)

                status_ev = f"single status ({statuses[0]})"

            elif distinct_statuses <= 2:
                components.append(40.0)

                status_ev = f"{distinct_statuses} distinct statuses"

            else:
                components.append(0.0)

                status_ev = f"{distinct_statuses} distinct statuses (varied)"

        else:
            status_ev = "no status data"

        # Payload consistency only when HTTP context is present.

        sent_vals = [e.bytes_sent for e in events]

        recv_vals = [e.bytes_received for e in events]

        def _cv(vals: list[int]) -> float:

            if len(vals) < 2:
                return 0.0

            m = sum(vals) / len(vals)

            if m <= 0:
                return 0.0

            var = sum((x - m) ** 2 for x in vals) / len(vals)

            return float((var**0.5) / m)

        sent_cv = _cv(sent_vals)

        recv_cv = _cv(recv_vals)

        if sent_vals or recv_vals:
            if sent_cv <= 0.05 and recv_cv <= 0.05:
                components.append(100.0)

                payload_ev = f"uniform payload (cv sent={sent_cv:.3f}, recv={recv_cv:.3f})"

            elif sent_cv <= 0.2 and recv_cv <= 0.2:
                components.append(60.0)

                payload_ev = f"mostly uniform payload (cv sent={sent_cv:.3f}, recv={recv_cv:.3f})"

            else:
                components.append(0.0)

                payload_ev = f"variable payload (cv sent={sent_cv:.3f}, recv={recv_cv:.3f})"

        else:
            payload_ev = "no payload data"

        uniformity_score = sum(components) / len(components) if components else 0.0

        uniformity_evidence = "; ".join(x for x in (method_ev, status_ev, payload_ev) if x)

    ss.signals.append(
        Signal(
            name="request_uniformity",
            score=uniformity_score,
            weight=0.08,
            evidence=uniformity_evidence,
            applicable=uniformity_applicable,
        )
    )

    # 10. Data exfiltration: a beacon that sends far more than it receives
    # is consistent with upload/exfiltration rather than normal request/response.
    total_sent = sum(e.bytes_sent for e in events)
    total_received = sum(e.bytes_received for e in events)
    exfil_applicable = total_sent > 0 or total_received > 0
    exfil_score = 0.0
    exfil_evidence = "no byte counters"
    if exfil_applicable:
        if total_received <= 0:
            exfil_score = 90.0
            exfil_evidence = f"sent {total_sent} bytes, received 0 (one-way upload)"
        else:
            ratio = total_sent / total_received
            if ratio >= 10.0:
                exfil_score = 80.0
                exfil_evidence = f"sent/received ratio {ratio:.1f} (heavy upload)"
            elif ratio >= 5.0:
                exfil_score = 50.0
                exfil_evidence = f"sent/received ratio {ratio:.1f}"
            else:
                exfil_evidence = f"sent/received ratio {ratio:.1f} (balanced)"
    ss.signals.append(
        Signal(
            name="data_exfiltration",
            score=exfil_score,
            weight=0.06,
            evidence=exfil_evidence,
            applicable=exfil_applicable and exfil_score > 0.0,
        )
    )

    # 10a. Suspicious hostname: DGA-like destinations (long, high-entropy, digit- or

    # hyphen-heavy, deeply nested) score as likely generated C2 domains. Applies only

    # to hostname destinations; IP literals are left inapplicable.

    hostname_score = 0.0

    hostname_evidence = "destination is not a hostname"

    hostname_applicable = False

    try:
        ipaddress.ip_address(dst)

        is_ip = True

    except ValueError:
        is_ip = False

    if dst and not is_ip and "." in dst:
        hostname_applicable = True

        labels = [lbl for lbl in dst.split(".") if lbl]

        name_part = dst.replace(".", "")

        length = len(name_part)

        entropy = 0.0

        if name_part:
            counts: dict[str, int] = {}

            for ch in name_part:
                counts[ch] = counts.get(ch, 0) + 1

            n = len(name_part)

            entropy = -sum((c / n) * math.log2(c / n) for c in counts.values())

        digit_ratio = (sum(1 for ch in name_part if ch.isdigit()) / length) if length else 0.0

        hyphens = dst.count("-")

        host_components: list[tuple[float, str]] = []

        if length >= 20:
            host_components.append((20.0, f"long name ({length} chars)"))

        if entropy >= 3.7:
            host_components.append((25.0, f"high entropy ({entropy:.2f})"))

        if digit_ratio >= 0.30:
            host_components.append((20.0, f"digit-heavy ({digit_ratio:.0%})"))

        if hyphens >= 3:
            host_components.append((15.0, f"{hyphens} hyphens"))

        if len(labels) >= 4:
            host_components.append((10.0, f"deep subdomain ({len(labels)} labels)"))

        if length >= 30:
            host_components.append((10.0, "very long name"))

        hostname_score = min(100.0, sum(c[0] for c in host_components))

        if host_components:
            hostname_evidence = "; ".join(c[1] for c in host_components)

        else:
            hostname_evidence = f"looks normal (len={length}, entropy={entropy:.2f})"

    ss.signals.append(
        Signal(
            name="suspicious_hostname",
            score=hostname_score,
            weight=0.06,
            evidence=hostname_evidence,
            applicable=hostname_applicable and hostname_score > 0,
        )
    )

    # 10b. Suspicious IP destination: beacons that call a raw public IP avoid DNS
    # and hostname-based detection. Private/reserved IPs are left inapplicable.

    ip_score = 0.0

    ip_evidence = "destination is not an IP literal"

    ip_applicable = False

    try:
        ip_obj = ipaddress.ip_address(dst)

        ip_applicable = True

        if config.is_allowlisted(dst):
            ip_score = 0.0

            ip_evidence = "destination is allowlisted"

        elif ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_multicast:
            ip_score = 0.0

            ip_evidence = f"private/reserved IP ({dst})"

        else:
            ip_score = 55.0

            ip_evidence = f"public IP destination ({dst}) avoids DNS/hostname checks"

    except ValueError:
        ip_applicable = False

    ss.signals.append(
        Signal(
            name="suspicious_ip",
            score=ip_score,
            weight=0.06,
            evidence=ip_evidence,
            applicable=ip_applicable,
        )
    )

    # 10. Time-window signal: beacons operating only during business hours are stealthier

    bh_count = sum(1 for e in events if e.ts is not None and _is_business_hours(e.ts, config))

    bh_ratio = bh_count / len(events) if events else 0.0

    stealthy = 0.3 < bh_ratio < 0.85  # not all, not none -> suspiciously scoped

    tw_evidence = f"{bh_count}/{len(events)} events in business hours ({bh_ratio:.0%})"

    ss.signals.append(
        Signal(
            name="time_window", score=40.0 if stealthy else 0.0, weight=0.05, evidence=tw_evidence
        )
    )

    # 11. Long session: a destination kept alive for 30+ minutes is beacon-like

    ts_list = [e.ts for e in events if e.ts is not None]

    long_session_applicable = len(ts_list) >= 2

    long_session_score = 0.0

    long_session_evidence = "insufficient timestamps"

    if long_session_applicable:
        span_seconds = (max(ts_list) - min(ts_list)).total_seconds()
        if span_seconds >= 30 * 60:
            long_session_score = 60.0
            long_session_evidence = f"session span {span_seconds / 60:.1f} min (long-lived)"
        else:
            long_session_evidence = f"session span {span_seconds / 60:.1f} min"

    ss.signals.append(
        Signal(
            name="long_session",
            score=long_session_score,
            weight=0.08,
            evidence=long_session_evidence,
            applicable=long_session_applicable,
        )
    )

    # 12. Night activity: beacons that fire almost entirely outside business
    # hours are stealthy (off-shift C2). Complements time_window.

    night_applicable = any(e.ts is not None for e in events)

    night_score = 0.0

    night_evidence = "no timestamps"

    if night_applicable:
        total_ts = sum(1 for e in events if e.ts is not None)

        off_hours = sum(
            1 for e in events if e.ts is not None and not _is_business_hours(e.ts, config)
        )

        off_ratio = off_hours / total_ts if total_ts else 0.0

        if total_ts >= 5 and off_ratio >= 0.85:
            night_score = 45.0

            night_evidence = (
                f"{off_hours}/{total_ts} events outside business hours "
                f"({off_ratio:.0%}) (night-only)"
            )

        else:
            night_evidence = (
                f"{off_hours}/{total_ts} events outside business hours ({off_ratio:.0%})"
            )

    ss.signals.append(
        Signal(
            name="night_activity",
            score=night_score,
            weight=0.04,
            evidence=night_evidence,
            applicable=night_applicable,
        )
    )

    # 13. Weekend activity: beacons firing almost entirely on non-business days.
    weekend_applicable = any(e.ts is not None for e in events)
    weekend_score = 0.0
    weekend_evidence = "no timestamps"
    if weekend_applicable:
        total_ts = sum(1 for e in events if e.ts is not None)
        weekend_events = sum(
            1
            for e in events
            if e.ts is not None and e.ts.weekday() not in (config.business_days or [])
        )
        weekend_ratio = weekend_events / total_ts if total_ts else 0.0
        if total_ts >= 5 and weekend_ratio >= 0.85:
            weekend_score = 45.0
            weekend_evidence = (
                f"{weekend_events}/{total_ts} events on weekend days ({weekend_ratio:.0%})"
            )
        else:
            weekend_evidence = (
                f"{weekend_events}/{total_ts} events on weekend days ({weekend_ratio:.0%})"
            )
    ss.signals.append(
        Signal(
            name="weekend_activity",
            score=weekend_score,
            weight=0.04,
            evidence=weekend_evidence,
            applicable=weekend_applicable and weekend_score > 0,
        )
    )

    # 14. Hour concentration: beacons firing almost entirely within a single
    # hour of the day are unusually scoped and easy to miss in hourly reviews.

    hour_applicable = any(e.ts is not None for e in events)

    hour_score = 0.0

    hour_evidence = "no timestamps"

    if hour_applicable:
        total_ts = sum(1 for e in events if e.ts is not None)

        hours: dict[int, int] = {}

        for e in events:
            if e.ts is not None:
                hours[e.ts.hour] = hours.get(e.ts.hour, 0) + 1

        top_hour = max(hours, key=lambda h: hours[h]) if hours else 0

        top_count = hours.get(top_hour, 0)

        hour_ratio = top_count / total_ts if total_ts else 0.0

        if total_ts >= 5 and hour_ratio >= 0.85:
            hour_score = 45.0

            hour_evidence = (
                f"{top_count}/{total_ts} events in hour {top_hour} "
                f"({hour_ratio:.0%}) (hour-concentrated)"
            )

        else:
            hour_evidence = (
                f"top hour {top_hour}: {top_count}/{total_ts} events ({hour_ratio:.0%})"
            )

    ss.signals.append(
        Signal(
            name="hour_concentration",
            score=hour_score,
            weight=0.04,
            evidence=hour_evidence,
            applicable=hour_applicable,
        )
    )

    # 15. Protocol anomaly: beacons over non-standard transport protocols
    # (anything other than TCP/UDP) are unusual and harder to inspect.

    proto = (events[0].proto or "").lower()

    proto_anomaly = proto not in {"tcp", "udp"}

    proto_evidence = (
        f"non-standard transport protocol ({proto})"
        if proto_anomaly
        else f"standard transport protocol ({proto})"
    )

    ss.signals.append(
        Signal(
            name="protocol_anomaly",
            score=50.0 if proto_anomaly else 0.0,
            weight=0.05,
            evidence=proto_evidence,
            applicable=proto_anomaly,
        )
    )

    # 16. Low jitter: beacons with near-zero interval variation are almost
    # certainly machine-scheduled rather than human-driven.

    low_jitter_applicable = periodicity.sample_count >= 2 and periodicity.mean_interval > 0

    low_jitter_score = 0.0

    low_jitter_evidence = "insufficient samples"

    if low_jitter_applicable:
        cv = periodicity.cv
        if cv <= 0.02:
            low_jitter_score = 70.0
            low_jitter_evidence = f"ultra-low jitter (cv={cv:.4f})"
        elif cv <= 0.05:
            low_jitter_score = 40.0
            low_jitter_evidence = f"very low jitter (cv={cv:.4f})"
        else:
            low_jitter_evidence = f"jitter cv={cv:.4f}"

    ss.signals.append(
        Signal(
            name="low_jitter",
            score=low_jitter_score,
            weight=0.05,
            evidence=low_jitter_evidence,
            applicable=low_jitter_applicable,
        )
    )

    # 17. Fixed session duration: beacons that reconnect in sessions of nearly
    # identical length (in time) are machine-scheduled rather than human-driven.

    fixed_session_applicable = False

    fixed_session_score = 0.0

    fixed_session_evidence = "insufficient sessions"

    sessions = segment_sessions([e for e in events if e.ts is not None])

    if len(sessions) >= 2:
        spans: list[float] = []

        for sess in sessions:
            ts_list = [e.ts for e in sess if e.ts is not None]

            if len(ts_list) >= 2:
                spans.append((max(ts_list) - min(ts_list)).total_seconds())

        if len(spans) >= 2:
            fixed_session_applicable = True

            mean_span = sum(spans) / len(spans)

            if mean_span > 0:
                variance = sum((x - mean_span) ** 2 for x in spans) / len(spans)

                cv = math.sqrt(variance) / mean_span

                if cv <= 0.10:
                    fixed_session_score = 55.0

                    fixed_session_evidence = (
                        f"fixed session duration (cv={cv:.3f}, n={len(spans)})"
                    )

                else:
                    fixed_session_evidence = f"session duration cv={cv:.3f}"

            else:
                fixed_session_evidence = "zero-duration sessions"

    ss.signals.append(
        Signal(
            name="fixed_session_duration",
            score=fixed_session_score,
            weight=0.05,
            evidence=fixed_session_evidence,
            applicable=fixed_session_applicable,
        )
    )

    return ss
