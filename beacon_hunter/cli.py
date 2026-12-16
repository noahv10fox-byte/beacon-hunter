"""CLI for Beacon Hunter."""

from __future__ import annotations

import contextlib
import csv
import io
import json
import math
import re
import sys
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import click
import yaml  # type: ignore
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from beacon_hunter import __version__
from beacon_hunter.baseline.baseline import Baseline, build_baseline
from beacon_hunter.campaigns import build_campaigns
from beacon_hunter.config import Config, resolve_timezone
from beacon_hunter.detection.dns_beacon import analyze_dns_events
from beacon_hunter.detection.periodicity import analyze_periodicity
from beacon_hunter.detection.scoring import Finding, score_finding
from beacon_hunter.detection.signals import compute_signals
from beacon_hunter.ingest.base import Event, normalize_events, parse_ts
from beacon_hunter.ingest.csv_ingest import (
    COLUMN_ALIASES,
    _find_col,
    event_from_row,
    parse_csv,
    to_port,
)
from beacon_hunter.ingest.json_ingest import parse_json
from beacon_hunter.ingest.zeek_ingest import parse_zeek, parse_zeek_dns
from beacon_hunter.mitre import techniques_for
from beacon_hunter.reporting.console import print_findings
from beacon_hunter.reporting.csv_report import write_csv
from beacon_hunter.reporting.dns_report import write_dns_json
from beacon_hunter.reporting.html_report import write_html
from beacon_hunter.reporting.json_report import write_json
from beacon_hunter.reporting.markdown_report import write_markdown
from beacon_hunter.reporting.metrics import write_prometheus
from beacon_hunter.reporting.ndjson_report import write_ndjson
from beacon_hunter.reporting.sarif import write_sarif
from beacon_hunter.safe import clean
from beacon_hunter.stream import LineTailer
from beacon_hunter.suppress import (
    finding_fingerprint,
    fingerprint_of,
    is_suppressed,
    load_suppressions,
)


def _force_utf8_console() -> None:
    """Best-effort UTF-8 output on Windows so box-drawing tables render."""
    if sys.platform != "win32":
        return
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            continue


console = Console()

_BANNER = (
    " \u2588\u2588\u2588   \u2588\u2588\u2588  \u2588\u2588\u2588   \u2588\u2588\u2588\u2588  \u2588\u2588\u2588\u2588  \u2588\u2588\u2588\u2588   \u2588\u2588\u2588  \u2588\u2588\u2588\u2588   \u2588\u2588   \u2588\u2588\u2588  \n"  # noqa: E501
    "\u2588       \u2588   \u2588  \u2588  \u2588     \u2588  \u2588  \u2588     \u2588     \u2588  \u2588  \u2588  \u2588   \u2588   \n"  # noqa: E501
    "\u2588       \u2588   \u2588\u2588\u2588   \u2588\u2588\u2588   \u2588\u2588\u2588    \u2588\u2588   \u2588\u2588\u2588   \u2588\u2588\u2588\u2588   \u2588   \n"  # noqa: E501
    "\u2588       \u2588   \u2588  \u2588  \u2588     \u2588 \u2588   \u2588        \u2588  \u2588     \u2588  \u2588   \u2588   \n"  # noqa: E501
    " \u2588\u2588\u2588   \u2588\u2588\u2588  \u2588\u2588\u2588   \u2588\u2588\u2588\u2588  \u2588  \u2588  \u2588\u2588\u2588\u2588  \u2588\u2588\u2588   \u2588     \u2588  \u2588  \u2588\u2588\u2588  \n"  # noqa: E501
    "\n"
    "dev by 15yrs old student.\n"
)


def _load_config(config_path):
    """Load config, converting invalid YAML into a clean CLI error."""
    try:
        return Config.load(config_path)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc


def _is_positive_finite_number(value):
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value) and value > 0
    except OverflowError:
        return False


def _positive_finite_float(ctx, param, value):
    if value is not None and not _is_positive_finite_number(value):
        raise click.BadParameter("must be finite and greater than zero", ctx=ctx, param=param)
    return value


def _load_ioc_file(path):
    """Load IOCs from a text file: one per line, '#' comments and blanks ignored."""
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if line:
                    out.append(line)
    except OSError as exc:
        raise click.ClickException(f"Could not read IOC file {path}: {exc}") from exc
    return out


def _load_baseline(baseline_path):
    """Load a baseline JSON file, converting corruption into a clean CLI error."""
    try:
        return Baseline.load(baseline_path)
    except (ValueError, OSError) as exc:
        raise click.ClickException(f"Could not read baseline {baseline_path}: {exc}") from exc


def _load_yaml_or_json(path: str):
    text = Path(path).read_text(encoding="utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        try:
            return yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise click.ClickException(f"{path} is not valid JSON or YAML: {exc}") from exc
    except OSError as exc:
        raise click.ClickException(f"Could not read {path}: {exc}") from exc


def _normalize_allowlist_entry(item) -> dict:
    host: Any = None
    if isinstance(item, str):
        host = item.strip()
        port = None
        note = "allowlisted"
        if ":" in host and "::" not in host:
            left, right = host.rsplit(":", 1)
            if right.isdigit():
                host = left
                port = int(right)
    elif isinstance(item, dict):
        host = (
            item.get("host")
            or item.get("destination")
            or item.get("domain")
            or item.get("hostname")
            or item.get("ip")
            or item.get("dst")
        )
        port = item.get("port", item.get("dst_port"))
        note = (
            item.get("note")
            or item.get("reason")
            or item.get("comment")
            or item.get("description")
            or "allowlisted"
        )
    else:
        raise click.ClickException("allowlist entries must be strings or objects")
    if not isinstance(host, str) or not host.strip():
        raise click.ClickException("allowlist entry is missing a host")
    host = str(host).strip()
    if any(ch.isspace() for ch in host):
        raise click.ClickException(f"invalid host in allowlist: {host!r}")
    if host.startswith("*."):
        suffix = host[2:]
        if not suffix or any(ch.isspace() for ch in suffix):
            raise click.ClickException(f"invalid host in allowlist: {host!r}")
    elif "/" in host:
        try:
            import ipaddress

            ipaddress.ip_network(host, strict=False)
        except ValueError as exc:
            raise click.ClickException(f"invalid host/CIDR in allowlist: {host!r}") from exc
    else:
        if not all(c.isalnum() or c in ".-_:" for c in host):
            raise click.ClickException(f"invalid host in allowlist: {host!r}")
    if port is not None:
        try:
            port = int(port)
        except (TypeError, ValueError) as exc:
            raise click.ClickException(f"invalid port in allowlist: {port!r}") from exc
        if port < 0 or port > 65535:
            raise click.ClickException(f"invalid port in allowlist: {port!r}")
    return {"host": host, "port": port, "reason": str(note)}


def _load_allowlist(path: str) -> list:
    data = _load_yaml_or_json(path)
    raw: Any = None
    if isinstance(data, dict):
        if (
            "host" in data
            or "destination" in data
            or "domain" in data
            or "hostname" in data
            or "ip" in data
            or "dst" in data
        ):
            raw = [data]
        elif "allowlist" in data:
            raw = data.get("allowlist")
        elif "entries" in data:
            raw = data.get("entries")
        elif "destinations" in data:
            raw = data.get("destinations")
        else:
            raw = [
                {"host": k, **(v if isinstance(v, dict) else {"note": v})} for k, v in data.items()
            ]
    elif isinstance(data, list):
        raw = data
    else:
        raise click.ClickException(f"{path}: top-level value must be a list or object")
    if raw is None:
        raw = []
    if not isinstance(raw, list):
        raise click.ClickException(f"{path}: allowlist entries must be a list")
    return [_normalize_allowlist_entry(item) for item in raw]


def _allowlist_matches(entry: dict, finding: Finding) -> bool:
    host = entry["host"].lower()
    dst = (finding.dst or "").lower()
    if host.startswith("*."):
        suffix = host[2:]
        matched = dst == suffix or dst.endswith("." + suffix)
    elif "/" in host:
        try:
            import ipaddress

            network = ipaddress.ip_network(host, strict=False)
            ip = ipaddress.ip_address(dst)
            matched = ip.version == network.version and ip in network
        except ValueError:
            matched = dst == host
    else:
        matched = dst == host
    if not matched:
        return False
    return not (entry.get("port") is not None and entry["port"] != finding.dst_port)


def _load_findings_baseline(path: str) -> set:
    data = _load_yaml_or_json(path)
    items: list = []
    if isinstance(data, dict):
        items = data.get("destinations") or data.get("fingerprints") or data.get("entries") or []
    elif isinstance(data, list):
        items = data
    else:
        raise click.ClickException(f"{path}: invalid baseline format")
    out = set()
    for item in items:
        if isinstance(item, str):
            out.add(item.strip().lower())
        elif isinstance(item, dict):
            fp = item.get("fingerprint") or item.get("id")
            if isinstance(fp, str) and fp.strip():
                out.add(fp.strip().lower())
            else:
                src_ip = item.get("src_ip") or item.get("source") or ""
                dst = item.get("dst") or item.get("destination") or item.get("host")
                port = item.get("dst_port", item.get("port"))
                proto = item.get("proto") or item.get("protocol") or "tcp"
                if isinstance(dst, str) and dst.strip() and isinstance(src_ip, str):
                    out.add(finding_fingerprint(src_ip, dst, port, proto))
    if not out and items:
        raise click.ClickException(f"{path}: no usable fingerprints found")
    return out


def _infer_format(path: str) -> str:
    """Guess the input format from the file extension (``.gz`` transparent)."""
    name = str(path).lower()
    if name.endswith(".gz"):
        name = name[:-3]
    if name.endswith((".log", ".zeek")):
        return "zeek"
    if name.endswith((".json", ".jsonl", ".ndjson")):
        return "json"
    return "csv"


def _parse_bound(value: str | None, label: str):
    """Parse a --since/--until bound, failing with a clean CLI error."""
    if value is None:
        return None
    dt = parse_ts(value)
    if dt is None:
        raise click.BadParameter(f"could not parse {label}={value!r} as a timestamp")
    return dt


def _dedupe_events(events: list[Event]) -> list[Event]:
    """Drop exact duplicate telemetry rows (common with overlapping log files)."""
    seen = set()
    unique: list[Event] = []
    for e in events:
        key = (e.ts_epoch, e.src_ip, e.dst, e.dst_port, e.proto)
        if key in seen:
            continue
        seen.add(key)
        unique.append(e)
    return unique


def _load_ack(path):
    """Load a suppression file, turning errors into clean CLI messages."""
    try:
        return load_suppressions(path)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc


def _filter_suppressed(findings: list[Finding], ack_file: str | None):
    """Drop acknowledged findings and return (kept, suppressed_count)."""
    if not ack_file:
        return findings, 0
    suppressed = _load_ack(ack_file)
    kept = [f for f in findings if not is_suppressed(f, suppressed)]
    return kept, len(findings) - len(kept)


def _load_events(path: str, fmt: str, dns: bool = False) -> list[Event]:
    if fmt == "auto":
        fmt = _infer_format(path)
    if fmt == "csv":
        return parse_csv(path)
    if fmt == "json":
        return parse_json(path)
    if fmt == "zeek":
        return parse_zeek_dns(path) if dns else parse_zeek(path)
    raise click.BadParameter(f"Unknown format: {fmt}")


def _parse_events_from_lines(lines: list[str], fmt: str) -> list[Event]:
    """Parse a chunk of lines for streaming mode (CSV with header, JSONL, or Zeek)."""
    if not lines:
        return []
    if fmt == "json":
        events: list[Event] = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    from beacon_hunter.ingest.json_ingest import _event_from_obj

                    events.append(_event_from_obj(obj))
            except Exception:  # nosec
                continue
        return events
    if fmt == "csv":
        text = "\n".join(lines)
        from beacon_hunter.ingest.csv_ingest import _detect_delimiter

        delimiter = _detect_delimiter(text)
        reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
        if not reader.fieldnames:
            return []
        mapping = {field: _find_col(list(reader.fieldnames), field) for field in COLUMN_ALIASES}
        return [event_from_row(row, mapping, source="csv-stream") for row in reader]
    if fmt == "zeek":
        from beacon_hunter.ingest.base import parse_ts

        # Zeek may declare a non-tab field separator on a #separator line.
        sep = "\t"
        for line in lines:
            if line.startswith("#separator"):
                raw = line[len("#separator") :].strip()
                try:
                    sep = raw.encode("utf-8").decode("unicode_escape") or "\t"
                except (UnicodeDecodeError, ValueError):
                    sep = "\t"
                break
        events = []
        fields: list[str] = []
        for line in lines:
            line = line.rstrip("\r\n")
            if line.startswith("#separator"):
                continue
            if line.startswith("#fields"):
                fields = line.split(sep)[1:]
                continue
            if line.startswith("#") or not line.strip() or not fields:
                continue
            cols = line.split(sep)
            if len(cols) < len(fields):
                continue
            row = dict(zip(fields, cols))
            from beacon_hunter.ingest.csv_ingest import to_int

            _host = row.get("host") or row.get("server_name")
            _dst = (row.get("id.resp_h") or "").strip().lower()
            if _host and _host != "-":
                _dst = _host.strip().lower()
            events.append(
                Event(
                    ts=parse_ts(row.get("ts")),  # type: ignore[arg-type]
                    src_ip=(row.get("id.orig_h") or "").strip(),
                    dst=_dst,
                    dst_port=to_port(row.get("id.resp_p")),
                    proto=(row.get("proto") or "tcp").strip().lower(),
                    bytes_sent=to_int(row.get("orig_bytes"), 0) or 0,
                    bytes_received=to_int(row.get("resp_bytes"), 0) or 0,
                    source="zeek-stream",
                )
            )
        return events
    return []


def _analyze_groups(
    events: list[Event], config: Config, baseline: Baseline | None
) -> list[Finding]:
    groups: dict[str, list[Event]] = {}
    for e in events:
        groups.setdefault(e.group_key, []).append(e)

    findings: list[Finding] = []
    counter = 0
    for group_events in groups.values():
        if len(group_events) < config.min_samples:
            continue
        periodicity = analyze_periodicity(
            group_events,
            min_samples=config.min_samples,
            cv_threshold=config.periodicity_cv_threshold,
            jitter_tolerance=config.jitter_tolerance,
            jitter_min_ratio=config.jitter_min_ratio,
        )
        signals = compute_signals(group_events, periodicity, config, baseline)
        finding = score_finding(group_events, periodicity, signals, config, finding_counter=counter)
        counter += 1
        findings.append(finding)
    return findings


def _write_report(
    findings: list[Finding],
    fmt: str,
    output: str | None,
    min_score: int,
    limit: int | None = None,
    suppressed: list | None = None,
) -> None:
    if fmt == "json":
        out_path = output or "findings.json"
        write_json(findings, out_path, min_score=min_score, suppressed=suppressed)
        console.print(f"[green]JSON report written to {out_path}[/green]")
    elif fmt == "sarif":
        out_path = output or "findings.sarif"
        write_sarif(findings, out_path, min_score=min_score)
        console.print(f"[green]SARIF report written to {out_path}[/green]")
    elif fmt == "html":
        out_path = output or "findings.html"
        write_html(findings, out_path, min_score=min_score)
        console.print(f"[green]HTML report written to {out_path}[/green]")
    elif fmt == "markdown":
        out_path = output or "findings.md"
        write_markdown(findings, out_path, min_score=min_score)
        console.print(f"[green]Markdown report written to {out_path}[/green]")
    elif fmt == "csv":
        out_path = output or "findings.csv"
        write_csv(findings, out_path, min_score=min_score)
        console.print(f"[green]CSV report written to {out_path}[/green]")
    elif fmt == "ndjson":
        out_path = output or "findings.ndjson"
        write_ndjson(findings, out_path, min_score=min_score)
        console.print(f"[green]NDJSON report written to {out_path}[/green]")
    else:
        print_findings(findings, min_score=min_score, limit=limit)


@click.group()
@click.version_option(version=__version__)
def main():
    """Beacon Hunter — detect periodic beaconing in authorized telemetry."""
    _force_utf8_console()
    for _stream in (sys.stderr,):
        _rec = getattr(_stream, "reconfigure", None)
        if _rec is not None:
            with contextlib.suppress(OSError, ValueError):
                _rec(encoding="utf-8")
    if getattr(sys.stderr, "isatty", lambda: False)():
        click.echo(_BANNER, err=True)


@main.command()
@click.argument("paths", nargs=-1, required=True, type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["auto", "csv", "json", "zeek"]),
    default="auto",
    help="Input format (auto = infer from extension)",
)
@click.option(
    "--baseline",
    "baseline_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Baseline JSON file",
)
@click.option(
    "--config",
    "config_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Config file",
)
@click.option(
    "--min-score", type=int, default=None, help="Exit non-zero if any finding >= this score"
)
@click.option(
    "--jitter-tolerance", type=float, default=None, help="Jitter tolerance (0.2 = +/-20%%)"
)
@click.option("--min-samples", type=int, default=None, help="Minimum events per group")
@click.option(
    "--cv-threshold", type=float, default=None, help="CV threshold for strict periodicity"
)
@click.option("--ioc", "ioc_list", multiple=True, help="IOC domain/IP to flag (repeatable)")
@click.option(
    "--ioc-file",
    "ioc_files",
    multiple=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Load IOCs from file(s), one per line",
)
@click.option(
    "--allow",
    "allow_list",
    multiple=True,
    help="Add allowlisted destination/domain/CIDR (repeatable)",
)
@click.option(
    "--allowlist",
    "allowlist_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Allowlist file (YAML/JSON) of known destinations to suppress",
)
@click.option(
    "-f",
    "--output-format",
    type=click.Choice(["table", "json", "ndjson", "sarif", "html", "markdown", "csv"]),
    default="table",
)
@click.option(
    "-o", "--output", type=click.Path(dir_okay=False), default=None, help="Output file path"
)
@click.option(
    "--fail-on",
    type=click.Choice(["none", "low", "medium", "high"]),
    default="low",
    help="Exit non-zero only for findings at/above this confidence (none = never fail)",
)
@click.option("--top", type=int, default=None, help="Show only the top N findings in table output")
@click.option(
    "--tz",
    "tz_name",
    default=None,
    help="IANA timezone or offset for business-hours (e.g. Europe/Madrid, +02:00)",
)
@click.option("--since", default=None, help="Only analyze events at/after this timestamp")
@click.option("--until", default=None, help="Only analyze events at/before this timestamp")
@click.option("--dedupe", is_flag=True, help="Drop identical duplicate events (overlapping logs)")
@click.option("--allow-empty", is_flag=True, help="Exit 0 instead of 3 when no events are parsed")
@click.option(
    "--ack-file",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="JSON list of acknowledged finding fingerprints to hide",
)
@click.option(
    "--exclude",
    "exclude_patterns",
    multiple=True,
    help="Skip findings whose src or dst matches this regex (repeatable)",
)
@click.option(
    "--metrics-out",
    type=click.Path(dir_okay=False),
    default=None,
    help="Write Prometheus textfile metrics here",
)
def analyze(
    paths,
    fmt,
    baseline_path,
    config_path,
    min_score,
    jitter_tolerance,
    min_samples,
    cv_threshold,
    ioc_list,
    ioc_files,
    allow_list,
    allowlist_path,
    output_format,
    output,
    fail_on,
    top,
    tz_name,
    since,
    until,
    dedupe,
    allow_empty,
    ack_file,
    metrics_out,
    exclude_patterns,
):
    """Analyze telemetry for beaconing patterns (batch)."""
    config = _load_config(config_path)
    if min_score is not None:
        config.min_score = min_score
    if jitter_tolerance is not None:
        config.jitter_tolerance = jitter_tolerance
    if min_samples is not None:
        config.min_samples = min_samples
    if cv_threshold is not None:
        config.periodicity_cv_threshold = cv_threshold
    if ioc_list:
        config.ioc_domains.extend(list(ioc_list))
    for ioc_path in ioc_files:
        config.ioc_domains.extend(_load_ioc_file(ioc_path))
    if allow_list:
        config.allowlist.extend(list(allow_list))
    allowlist_entries = _load_allowlist(allowlist_path) if allowlist_path else []
    if tz_name:
        config.timezone = tz_name
        config.tz = resolve_timezone(tz_name)

    since_dt = _parse_bound(since, "--since")
    until_dt = _parse_bound(until, "--until")

    events = normalize_events([e for p in paths for e in _load_events(p, fmt)])
    if dedupe:
        events = _dedupe_events(events)
    if since_dt is not None or until_dt is not None:
        events = [
            e
            for e in events
            if (since_dt is None or e.ts >= since_dt) and (until_dt is None or e.ts <= until_dt)
        ]
    if not events:
        console.print("[yellow]No valid events parsed.[/yellow]")
        sys.exit(0 if allow_empty else 3)

    baseline = None
    findings_baseline_fps = None
    if baseline_path:
        try:
            data = _load_yaml_or_json(baseline_path)
        except click.ClickException:
            raise
        if isinstance(data, dict) and (
            "known_destinations" in data or "typical_intervals" in data or "src_known_dsts" in data
        ):
            baseline = _load_baseline(baseline_path)
        else:
            findings_baseline_fps = _load_findings_baseline(baseline_path)
    findings = _analyze_groups(events, config, baseline)
    if exclude_patterns:
        compiled = []
        for pattern in exclude_patterns:
            try:
                compiled.append(re.compile(pattern))
            except re.error as exc:
                raise click.BadParameter(f"invalid --exclude regex {pattern!r}: {exc}") from exc
        findings = [
            f for f in findings if not any(p.search(f.dst) or p.search(f.src_ip) for p in compiled)
        ]
    allowlist_suppressed = []
    if allowlist_entries:
        kept = []
        for f in findings:
            matched = None
            for entry in allowlist_entries:
                if _allowlist_matches(entry, f):
                    matched = entry
                    break
            if matched:
                allowlist_suppressed.append((f, matched["reason"]))
            else:
                kept.append(f)
        findings = kept
    findings, ack_suppressed_count = _filter_suppressed(findings, ack_file)
    if allowlist_suppressed:
        console.print(f"[dim]{len(allowlist_suppressed)} finding(s) suppressed by allowlist[/dim]")
    if ack_suppressed_count:
        console.print(f"[dim]{ack_suppressed_count} finding(s) hidden by ack file[/dim]")
    if findings_baseline_fps is not None:
        new_findings = [
            f for f in findings if fingerprint_of(f).lower() not in findings_baseline_fps
        ]
        if new_findings:
            for f in new_findings:
                console.print(
                    f"[yellow]New destination not in baseline: {f.dst} ({f.src_ip})[/yellow]"
                )
        else:
            console.print("[green]All destinations are already in the baseline.[/green]")
    rank = {"none": 0, "low": 1, "medium": 2, "high": 3}.get(fail_on, 1)
    if rank == 0:
        actionable = []
    else:
        actionable = [
            f
            for f in findings
            if f.score >= config.min_score
            and {"low": 1, "medium": 2, "high": 3}.get(f.confidence, 1) >= rank
        ]

    _write_report(
        findings, output_format, output, config.min_score, top, suppressed=allowlist_suppressed
    )

    total_suppressed = len(allowlist_suppressed) + ack_suppressed_count
    if metrics_out:
        write_prometheus(
            findings, metrics_out, min_score=config.min_score, suppressed=total_suppressed
        )
        console.print(f"[green]Metrics written to {metrics_out}[/green]")

    if actionable:
        console.print(
            f"\n[red][!] {len(actionable)} finding(s) at or above threshold {config.min_score}[/red]"  # noqa: E501
        )
        sys.exit(1)
    sys.exit(0)


@main.command("analyze-dns")
@click.argument("paths", nargs=-1, required=True, type=click.Path(exists=True, dir_okay=False))
@click.option("--format", "fmt", type=click.Choice(["auto", "csv", "json", "zeek"]), default="csv")
@click.option("--config", "config_path", type=click.Path(exists=True, dir_okay=False), default=None)
@click.option(
    "--min-score",
    type=int,
    default=None,
    help="Minimum score to report (default: config min_score)",
)
@click.option(
    "--fail-on",
    type=click.Choice(["none", "low", "medium", "high"]),
    default="low",
    help="Exit non-zero only for findings at/above this confidence (none = never fail)",
)
@click.option("--top", type=int, default=None, help="Show only the top N findings in table output")
@click.option(
    "--allow",
    "allow_list",
    multiple=True,
    help="Add allowlisted destination/domain/CIDR (repeatable)",
)
@click.option("--allow-empty", is_flag=True, help="Exit 0 instead of 3 when no events are parsed")
@click.option(
    "--ack-file",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="JSON list of acknowledged finding fingerprints to hide",
)
@click.option("-o", "--output", type=click.Path(dir_okay=False), default=None)
def analyze_dns(
    paths, fmt, config_path, min_score, fail_on, top, allow_list, allow_empty, ack_file, output
):
    """Analyze DNS telemetry for beaconing/DGA-like patterns."""
    config = _load_config(config_path)
    if allow_list:
        config.allowlist.extend(list(allow_list))
    if min_score is None:
        min_score = config.min_score
    events = normalize_events([e for p in paths for e in _load_events(p, fmt, dns=True)])
    if not events:
        console.print("[yellow]No valid events parsed.[/yellow]")
        sys.exit(0 if allow_empty else 3)

    findings = analyze_dns_events(events, config)
    findings, suppressed_count = _filter_suppressed(findings, ack_file)
    filtered = [f for f in findings if f.score >= min_score]

    if output:
        write_dns_json(filtered, output, min_score=0)
        console.print(f"[green]DNS findings written to {output}[/green]")

    if not filtered:
        console.print("[green]No DNS beaconing findings above threshold.[/green]")
        sys.exit(0)

    table = Table(title="DNS Beaconing Findings", show_lines=True)
    table.add_column("Src")
    table.add_column("Base Domain")
    table.add_column("Score", justify="right")
    table.add_column("Grade", justify="center")
    table.add_column("Conf", justify="center")
    table.add_column("Queries", justify="right")
    table.add_column("Unique Subs", justify="right")
    table.add_column("Max Entropy", justify="right")
    table.add_column("CV", justify="right")
    table.add_column("Signals")
    for f in filtered:
        sigs = ", ".join(clean(s.get("name")) for s in f.signals if isinstance(s, dict))
        table.add_row(
            escape(clean(f.src_ip)),
            escape(clean(f.base_domain)),
            f"{f.score:.1f}",
            escape(clean(f.grade)),
            escape(clean(f.confidence)),
            str(f.query_count),
            str(f.unique_subdomains),
            f"{f.max_entropy:.2f}",
            f"{f.periodicity.cv:.3f}",
            escape(sigs),
        )
    if top is not None and top >= 0:
        table.rows = table.rows[:top]
        console.print(table)
    else:
        console.print(table)
    if suppressed_count:
        console.print(f"[dim]{suppressed_count} finding(s) hidden by ack file[/dim]")
    rank = {"none": 0, "low": 1, "medium": 2, "high": 3}.get(fail_on, 1)
    actionable = (
        []
        if rank == 0
        else [
            f for f in filtered if {"low": 1, "medium": 2, "high": 3}.get(f.confidence, 1) >= rank
        ]
    )
    sys.exit(1 if actionable else 0)


@main.command("analyze-stream")
@click.argument("path", type=click.Path(exists=True, dir_okay=False))
@click.option("--format", "fmt", type=click.Choice(["csv", "json", "zeek"]), default="json")
@click.option("--config", "config_path", type=click.Path(exists=True, dir_okay=False), default=None)
@click.option(
    "--baseline", "baseline_path", type=click.Path(exists=True, dir_okay=False), default=None
)
@click.option("--min-score", type=int, default=None)
@click.option(
    "--poll",
    type=float,
    callback=_positive_finite_float,
    default=None,
    help="Poll interval seconds (must be greater than zero)",
)
@click.option("--window-seconds", type=int, default=None, help="Rolling window size in seconds")
def analyze_stream(path, fmt, config_path, baseline_path, min_score, poll, window_seconds):
    """Follow a growing log file and alert on beaconing (streaming/incremental)."""
    config = _load_config(config_path)
    if min_score is not None:
        config.min_score = min_score
    if poll is not None:
        config.stream_poll_seconds = poll
    if window_seconds is not None:
        config.stream_window_seconds = window_seconds
    if not _is_positive_finite_number(config.stream_poll_seconds):
        raise click.ClickException("stream_poll_seconds must be finite and greater than zero")
    baseline = _load_baseline(baseline_path) if baseline_path else None

    console.print(
        f"[cyan]Streaming {path} (format={fmt}, window={config.stream_window_seconds}s, "
        f"poll={config.stream_poll_seconds}s). Ctrl+C to stop.[/cyan]"
    )
    tailer = LineTailer(path)
    buffer: list[Event] = []
    header_line: str | None = None
    zeek_header: dict[str, str] = {}
    alerted: set = set()

    try:
        while True:
            new_lines = tailer.read_new()
            if tailer.rotated:
                # A new file may use different columns/fields.
                header_line = None
                zeek_header = {}
            if new_lines:
                if fmt == "csv":
                    if header_line is None:
                        for i, line in enumerate(new_lines):
                            if line.strip():
                                header_line = line
                                data_lines = new_lines[i + 1 :]
                                break
                        else:
                            data_lines = []
                    else:
                        data_lines = [
                            ln
                            for ln in new_lines
                            if ln.strip() and ln.strip() != header_line.strip()
                        ]
                    if header_line and data_lines:
                        buffer.extend(
                            normalize_events(
                                _parse_events_from_lines([header_line] + data_lines, "csv")
                            )
                        )
                elif fmt == "json":
                    buffer.extend(normalize_events(_parse_events_from_lines(new_lines, "json")))
                elif fmt == "zeek":
                    for line in new_lines:
                        if line.startswith("#separator"):
                            zeek_header["separator"] = line
                        elif line.startswith("#fields"):
                            zeek_header["fields"] = line
                    if zeek_header.get("fields"):
                        data = list(zeek_header.values()) + [
                            ln for ln in new_lines if not ln.startswith("#") and ln.strip()
                        ]
                        buffer.extend(normalize_events(_parse_events_from_lines(data, "zeek")))

            if buffer:
                latest = max(e.ts_epoch for e in buffer)
                cutoff = latest - config.stream_window_seconds
                buffer = [e for e in buffer if e.ts_epoch >= cutoff]

            if buffer:
                for f in _analyze_groups(buffer, config, baseline):
                    if f.score < config.min_score:
                        continue
                    key = f"{f.src_ip}|{f.dst}|{f.dst_port}"
                    if key in alerted:
                        continue
                    alerted.add(key)
                    console.print(
                        f"[red][ALERT][/red] {escape(clean(f.src_ip))} -> {escape(clean(f.dst))}:"
                        f"{f.dst_port or '*'} score={f.score:.1f} grade={escape(clean(f.grade))} "
                        f"conf={escape(clean(f.confidence))} cv={f.periodicity.cv:.3f} "
                        f"interval={f.periodicity.mean_interval:.1f}s samples={f.sample_count}"
                    )

            time.sleep(config.stream_poll_seconds)
    except KeyboardInterrupt:
        console.print("\n[yellow]Stream stopped.[/yellow]")


@main.command("config-check")
@click.option(
    "--config",
    "config_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Config file to validate",
)
def config_check(config_path):
    """Validate the configuration, show effective values, flag unknown keys."""
    path = config_path
    if path is None:
        for candidate in ("beacon-hunter.yaml", "beacon_hunter.yaml", ".beacon-hunter.yaml"):
            if Path(candidate).exists():
                path = candidate
                break

    data = {}
    if path:
        import yaml  # type: ignore

        try:
            data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        except Exception as exc:
            raise click.ClickException(f"Invalid YAML in {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise click.ClickException(f"{path}: top-level value must be a mapping")

    cfg = _load_config(path)
    keys = [
        "min_score",
        "min_samples",
        "periodicity_cv_threshold",
        "jitter_tolerance",
        "jitter_min_ratio",
        "volume_anomaly_ratio",
        "timezone",
        "business_hours_start",
        "business_hours_end",
        "business_days",
        "dns_long_subdomain_len",
        "dns_entropy_threshold",
        "dns_min_unique_subdomains",
        "stream_poll_seconds",
        "stream_window_seconds",
    ]
    table = Table(title=f"Effective configuration ({path or 'defaults'})")
    table.add_column("Key")
    table.add_column("Value", style="cyan")
    for key in keys:
        table.add_row(key, str(getattr(cfg, key)))
    table.add_row("allowlist", ", ".join(cfg.allowlist) or "(empty)")
    table.add_row("ioc_domains", ", ".join(cfg.ioc_domains) or "(empty)")
    console.print(table)

    problems = []
    if cfg.min_samples < 2:
        problems.append("min_samples must be >= 2")
    if not 0 <= cfg.business_hours_start <= 23 or not 0 <= cfg.business_hours_end <= 24:
        problems.append("business hours must be within 0-24")
    if cfg.periodicity_cv_threshold <= 0:
        problems.append("periodicity_cv_threshold must be > 0")
    if not _is_positive_finite_number(cfg.stream_poll_seconds):
        problems.append("stream_poll_seconds must be finite and > 0")
    if not 0 <= cfg.jitter_tolerance < 1:
        problems.append("jitter_tolerance must be in [0, 1)")
    if (
        cfg.timezone.upper() not in {"UTC", "Z", "GMT"}
        and cfg.tz is not None
        and cfg.tz.utcoffset(None) == timedelta(0)
    ):
        problems.append(f"timezone {cfg.timezone!r} could not be resolved; falling back to UTC")
    unknown = sorted(k for k in data if k not in Config.__dataclass_fields__)

    for problem in problems:
        console.print(f"[red]error: {escape(problem)}[/red]")
    if unknown:
        console.print(
            "[yellow]warning: unknown key(s) ignored: "
            + ", ".join(escape(str(k)) for k in unknown)
            + "[/yellow]"
        )
    if problems or unknown:
        sys.exit(1)
    console.print("[green]Configuration is valid.[/green]")
    sys.exit(0)


@main.command()
@click.argument("paths", nargs=-1, required=False, type=click.Path(exists=True, dir_okay=False))
@click.option("--format", "fmt", type=click.Choice(["auto", "csv", "json", "zeek"]), default="csv")
@click.option(
    "--input",
    "input_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Findings JSON to convert into a baseline",
)
@click.option("--output", "-o", type=click.Path(dir_okay=False), default="baseline.json")
@click.option("--window-days", type=int, default=7)
def baseline(paths, fmt, input_path, output, window_days):
    """Build a baseline from historical telemetry or a saved findings report."""
    if input_path:
        findings = _read_findings_file(input_path)
        seen = set()
        entries = []
        for f in findings:
            fp = fingerprint_of(f)
            if fp in seen:
                continue
            seen.add(fp)
            entries.append(
                {
                    "src_ip": f.src_ip,
                    "dst": f.dst,
                    "dst_port": f.dst_port,
                    "proto": f.proto,
                    "fingerprint": fp,
                }
            )
        data = {"destinations": entries}
        with open(output, "w", encoding="utf-8") as fh:
            yaml.safe_dump(data, fh, sort_keys=False, allow_unicode=True)
        console.print(f"[green]Baseline saved to {output} ({len(entries)} destinations)[/green]")
        return
    if not paths:
        raise click.ClickException("provide input files or --input")
    events = normalize_events([e for p in paths for e in _load_events(p, fmt)])
    if not events:
        console.print("[yellow]No valid events parsed.[/yellow]")
        sys.exit(3)
    b = build_baseline(events, window_days=window_days)
    b.save(output)
    console.print(
        f"[green]Baseline saved to {output} ({len(b.known_destinations)} destinations)[/green]"
    )


@main.command("selftest")
def selftest():
    """Run built-in synthetic checks to confirm the installation works."""
    from beacon_hunter.selftest import run_selftest

    results = run_selftest()
    table = Table(title="Beacon Hunter Self-Test", show_lines=True)
    table.add_column("Scenario")
    table.add_column("Result", justify="center")
    table.add_column("Detail", style="dim")
    for r in results:
        mark = "[green]PASS[/green]" if r["ok"] else "[red]FAIL[/red]"
        table.add_row(r["name"], mark, str(r["detail"]))
    console.print(table)
    failed = [r for r in results if not r["ok"]]
    if failed:
        console.print(f"[red]{len(failed)} self-test scenario(s) failed.[/red]")
        sys.exit(1)
    console.print(f"[green]All {len(results)} self-test scenarios passed.[/green]")
    sys.exit(0)


def _read_findings_file(input_path: str) -> list[Finding]:
    """Load a saved findings JSON with size and shape validation."""
    max_bytes = 256 * 1024 * 1024
    try:
        size = Path(input_path).stat().st_size
    except OSError as exc:
        raise click.ClickException(f"Could not read findings file {input_path}: {exc}") from exc
    if size > max_bytes:
        raise click.ClickException(
            f"Findings file {input_path} is {size / (1024 * 1024):.0f} MiB; "
            "refusing to load more than 256 MiB."
        )
    try:
        data = json.loads(Path(input_path).read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        raise click.ClickException(f"Could not read findings file {input_path}: {exc}") from exc
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        items = data["findings"]
    elif isinstance(data, list):
        items = data
    else:
        raise click.ClickException(
            "Not a Beacon Hunter findings file (expected a list or {'findings': [...]})."
        )
    return [Finding.from_dict(x) for x in items if isinstance(x, dict)]


@main.command("report")
@click.argument("input", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "-f",
    "--output-format",
    "--format",
    type=click.Choice(["table", "json", "ndjson", "sarif", "html", "markdown", "csv"]),
    default="html",
)
@click.option(
    "-o", "--output", type=click.Path(dir_okay=False), default=None, help="Output file path"
)
@click.option("--min-score", type=int, default=0)
def report_cmd(input, output_format, output, min_score):
    """Re-render a saved findings JSON into another format (no re-detection)."""
    findings = _read_findings_file(input)
    suppressed = []
    try:
        raw = json.loads(Path(input).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raw = {}
    for item in (raw.get("suppressed") if isinstance(raw, dict) else []) or []:
        if not isinstance(item, dict):
            continue
        try:
            f = Finding.from_dict(item)
        except Exception:  # nosec
            continue
        suppressed.append((f, item.get("suppressed_reason", "allowlisted")))
    _write_report(findings, output_format, output, min_score, suppressed=suppressed)


@main.command("ack")
@click.argument("input", type=click.Path(exists=True, dir_okay=False))
@click.option("--id", "finding_ids", multiple=True, help="Finding id to acknowledge (repeatable)")
@click.option(
    "--min-score",
    type=int,
    default=0,
    show_default=True,
    help="Only acknowledge at/above this score",
)
@click.option(
    "--reason", default="triaged", show_default=True, help="Reason recorded with each fingerprint"
)
@click.option(
    "-o", "--output", type=click.Path(dir_okay=False), default="ack.json", show_default=True
)
def ack_cmd(input, finding_ids, min_score, reason, output):
    """Add findings to an ack file so later runs hide them (fingerprint based)."""
    findings = _read_findings_file(input)
    wanted = set(finding_ids)
    selected = [
        finding
        for finding in findings
        if finding.score >= min_score and (not wanted or finding.finding_id in wanted)
    ]
    if not selected:
        console.print("[yellow]No finding matched; nothing acknowledged.[/yellow]")
        raise SystemExit(1)

    entries: list[dict] = []
    target = Path(output)
    if target.exists():
        try:
            existing = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise click.ClickException(f"{output} is not valid JSON: {exc}") from exc
        if isinstance(existing, dict):
            if isinstance(existing.get("noise"), dict):
                existing = existing["noise"]
            else:
                existing = existing.get("suppressed") or []
        if isinstance(existing, dict):
            entries = [{"fingerprint": key, "reason": value} for key, value in existing.items()]
        elif isinstance(existing, list):
            entries = [entry for entry in existing if isinstance(entry, dict)]

    known = {str(entry.get("fingerprint", "")).lower() for entry in entries}
    added = 0
    for finding in selected:
        fingerprint = fingerprint_of(finding)
        if fingerprint in known:
            continue
        entries.append(
            {
                "fingerprint": fingerprint,
                "reason": clean(reason),
                "dst": clean(finding.dst),
                "src_ip": clean(finding.src_ip),
                "finding_id": clean(finding.finding_id),
            }
        )
        known.add(fingerprint)
        added += 1

    payload = {"tool": "beacon-hunter", "suppressed": entries}
    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + chr(10), encoding="utf-8")
    console.print(f"[green]Acknowledged {added} finding(s) in {output}[/green]")
    if added == 0:
        console.print("[dim]All selected findings were already acknowledged.[/dim]")
    console.print(f"[dim]Use --ack-file {output} on the next run to hide them.[/dim]")


@main.command("explain")
@click.argument("input", type=click.Path(exists=True, dir_okay=False))
@click.option("--id", "finding_id", default=None, help="Finding id (default: highest score)")
def explain_cmd(input, finding_id):
    """Explain how a saved finding got its score (per-signal + counterfactual)."""
    findings = _read_findings_file(input)
    if not findings:
        console.print("[yellow]No findings in file.[/yellow]")
        sys.exit(0)
    if finding_id:
        matches = [f for f in findings if f.finding_id == finding_id]
        if not matches:
            available = ", ".join(f.finding_id for f in findings[:10])
            raise click.ClickException(f"Finding {finding_id!r} not found. Available: {available}")
        finding = matches[0]
    else:
        finding = max(findings, key=lambda f: f.score)

    caption = (
        f"[bold]{escape(clean(finding.finding_id))}[/bold] "
        f"{escape(clean(finding.src_ip))} -> {escape(clean(finding.dst))}:{finding.dst_port or '*'}"
    )
    console.print(caption)
    console.print(
        f"  score={finding.score:.1f}  grade={escape(clean(finding.grade))}  "
        f"confidence={escape(clean(finding.confidence))}  samples={finding.sample_count}"
    )
    grid = (
        f"  grid={finding.periodicity.interval_grid:.0f}s"
        if finding.periodicity.interval_grid
        else ""
    )
    console.print(
        f"  mean_interval={finding.periodicity.mean_interval:.1f}s  "
        f"cv={finding.periodicity.cv:.4f}  jitter_ratio={finding.periodicity.jitter_ratio:.2f}{grid}"  # noqa: E501
    )
    techniques = techniques_for(finding)
    console.print(
        f"  fingerprint={fingerprint_of(finding)}  ATT&CK: {', '.join(t['id'] for t in techniques) or '-'}"  # noqa: E501
    )

    applied = [s for s in finding.signals.signals if s.applicable]
    total_weight = sum(s.weight for s in applied) or 1.0
    table = Table(title="Signal contributions (points of the weighted average)")
    table.add_column("Signal")
    table.add_column("Score", justify="right")
    table.add_column("Weight", justify="right")
    table.add_column("Points", justify="right")
    table.add_column("Evaluated")
    for signal in finding.signals.signals:
        points = (signal.score * signal.weight / total_weight) if signal.applicable else 0.0
        table.add_row(
            escape(clean(signal.name)),
            f"{signal.score:.0f}",
            f"{signal.weight:.2f}",
            f"{points:.1f}",
            "yes" if signal.applicable else "not evaluated",
        )
    console.print(table)

    allowlisted = any(
        s.name == "destination_novelty" and "allowlisted" in s.evidence
        for s in finding.signals.signals
    )
    if allowlisted:
        console.print(
            "  This destination is allowlisted; the score already reflects the 0.3x dampening."
        )
    else:
        console.print(
            f"  Counterfactual: if this destination were allowlisted, the score would be ~{finding.score * 0.3:.1f}."  # noqa: E501
        )
    console.print(
        "[dim]Scores rank investigation candidates; they are not proof of compromise.[/dim]"
    )


@main.command("campaigns")
@click.argument("inputs", nargs=-1, required=True, type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--min-hosts", type=int, default=2, show_default=True, help="Distinct sources required"
)
@click.option(
    "--relax", is_flag=True, help="Fold IPs into /24 or /64 and hostnames into their parent domain"
)
@click.option(
    "-f", "--output-format", type=click.Choice(["table", "json", "markdown"]), default="table"
)
@click.option(
    "-o", "--output", type=click.Path(dir_okay=False), default=None, help="Output file path"
)
def campaigns_cmd(inputs, min_hosts, relax, output_format, output):
    """Group saved findings by destination to spot infrastructure shared across hosts."""
    findings: list[Finding] = []
    for path in inputs:
        findings.extend(_read_findings_file(path))
    results = build_campaigns(findings, min_hosts=min_hosts, relax=relax)

    if output_format == "json":
        target = output or "campaigns.json"
        payload = {"tool": "beacon-hunter", "campaigns": [c.to_dict() for c in results]}
        Path(target).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        console.print(f"[green]Campaigns written to {target}[/green]")
        return
    if output_format == "markdown":
        target = output or "campaigns.md"
        lines = [
            "| Destination | Hosts | Findings | Max | Avg | Interval (s) | ATT&CK |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for campaign in results:
            interval = campaign.interval_seconds
            lines.append(
                f"| {clean(campaign.key).replace('|', chr(92) + '|')} | {len(campaign.hosts)} | {len(campaign.findings)} | "  # noqa: E501
                f"{campaign.max_score:.1f} | {campaign.avg_score:.1f} | "
                f"{interval if interval is not None else '-'} | {', '.join(campaign.techniques) or '-'} |"  # noqa: E501
            )
        Path(target).write_text("\n".join(lines) + "\n", encoding="utf-8")
        console.print(f"[green]Campaigns written to {target}[/green]")
        return

    if not results:
        console.print("[yellow]No destination is shared by enough distinct sources.[/yellow]")
        return
    table = Table(title="Shared-infrastructure campaigns", show_lines=True)
    table.add_column("Destination")
    table.add_column("Hosts", justify="right")
    table.add_column("Max", justify="right")
    table.add_column("Confidence")
    table.add_column("Interval", justify="right")
    table.add_column("ATT&CK")
    for campaign in results:
        confidence = ", ".join(
            f"{name}:{count}" for name, count in sorted(campaign.confidence.items())
        )
        interval = campaign.interval_seconds
        table.add_row(
            escape(clean(campaign.key)),
            str(len(campaign.hosts)),
            f"{campaign.max_score:.1f}",
            escape(confidence),
            f"{interval:g}s" if interval is not None else "-",
            escape(", ".join(campaign.techniques) or "-"),
        )
    console.print(table)
    console.print(
        "[dim]A shared destination is a campaign candidate; it is not proof of a shared actor.[/dim]"  # noqa: E501
    )


if __name__ == "__main__":
    main()
