# Beacon Hunter

[![CI](https://github.com/noahv10fox-byte/beacon-hunter/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/beacon-hunter/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Detect periodic C2-like beaconing and synthetic communications in authorized network telemetry.**

Blue-team detection tool: ingests authorized proxy/DNS/firewall/Zeek logs, learns a baseline of normal traffic, and flags destinations that communicate with suspicious regularity (including jittered beacons), unusual volume, or anomalous context.

![Beacon Hunter dashboard](docs/dashboard.png)

## ⚠️ Scope and authorization

Beacon Hunter is a **defensive detection tool**. It only analyzes telemetry you are authorized to access. It does **not** capture, intercept, or exfiltrate traffic. It does not execute code on remote hosts. It does not attempt to access accounts or systems without permission.

- Only run against telemetry you own or are explicitly authorized to analyze.
- Do not use it to monitor individuals without proper authorization and legal basis.
- Treat all findings as hypotheses requiring investigation, not as proof.

## Features (v0.8)

- **Multi-source ingest**: CSV (comma/semicolon/tab/pipe/space auto-detected), JSON (array / wrapper / JSONL streamed line-by-line), Zeek conn.log and dns.log; transparent `.gz` decompression; multiple input files per run.
- **Works with real exports out of the box**: column synonyms for generic proxies, Cloudflare Logpush CSV, Palo Alto, Fortinet and AWS VPC Flow Logs (space-delimited, `srcaddr`/`dstaddr`/`dstport`).
- **Periodicity detection**: interval analysis (mean, std, CV, dominant period) per (src, dst, port/proto).
- **Jitter-tolerant detection**: flags beacons with variable intervals using a configurable jitter tolerance (`jitter_tolerance`, `jitter_min_ratio`) and autocorrelation.
- **Session-aware periodicity**: a stream split by long gaps is scored on its most periodic session, so beacons that pause and resume are not drowned by their own silence; session counts are reported in JSON.
- **Baseline learning**: learn normal destinations, per-source known destinations, intervals, volumes, and user-agents from historical telemetry.
- **Context signals**: destination novelty (global + "new destination from this host"), internal IOC reputation lists, rare/uncommon user-agent, unusual port, volume anomaly, interval deviation, burst-then-silence, small payload, and business-hours time-window signal.
- **JSON schema version**: JSON reports carry a top-level `schema_version` (`1.4`) so consumers can detect format changes; new fields are added without breaking older readers.
- **Request uniformity signal**: repeated HTTP method/status code and uniform payload size raise the score (scripted beacon), while varied telemetry lowers it; only applies when method/status data exists.
- **Suspicious hostname signal**: destination hostnames that look DGA-generated (long, high-entropy, digit- or hyphen-heavy, deeply nested) raise the score, so C2 domains are caught even without DNS telemetry.
- **Suspicious IP signal**: destinations that are raw public IP addresses raise the score, because they bypass DNS and hostname-based detection; private, reserved and allowlisted IPs stay neutral.
- **Data exfiltration signal**: destinations that send far more bytes than they receive raise the score (90 when nothing is received, 80 for a sent/received ratio of 10 or more, 50 for a ratio of 5 or more), so upload-only C2 and exfiltration are visible; balanced, download-only and missing byte counters stay neutral.
- **Confidence classification**: each finding carries a `confidence` (high/medium/low) combining score, periodicity, and IOC reputation.
- **MITRE ATT&CK annotation**: each finding is tagged with conservative ATT&CK techniques (T1071 / T1071.001 / T1071.004, T1571, T1105, T1568.002) in JSON, SARIF, CSV, Markdown, HTML and the console.
- **DNS beaconing module**: detects periodic DNS queries plus DGA-like indicators (long/high-entropy subdomains, many unique subdomains under a base domain).
- **Output**: rich table, JSON, SARIF 2.1.0, CSV (formula-injection safe for spreadsheets/SOC), a self-contained HTML dashboard (timeline, top destinations, drill-down per finding), and Markdown for PR comments/tickets.
- **Streaming / incremental mode**: follow a growing log file (`analyze-stream`) with a rolling window and real-time alerts.
- **CI-friendly**: `--min-score` and `--fail-on {none,low,medium,high}` exit non-zero for automated gating by score and confidence; exit code `3` means "no events parsed" so broken exports never pass silently.
- **Analysis windows**: `--since`/`--until` bound the events analyzed, `--tz` selects the timezone used for business hours, and `--dedupe` drops duplicate rows from overlapping logs.
- **Config validation**: `config-check` prints effective settings and fails on unknown keys or out-of-range values.
- **Triage workflow**: stable finding fingerprints plus `--ack-file` to hide already-triaged noise while keeping the CI gate meaningful.
- **Observability**: `--metrics-out` writes Prometheus textfile metrics (findings by confidence, top score, suppressed count) for Grafana/alerting without any network code.
- **Explainable scoring**: `explain` prints the per-signal contribution points, ATT&CK tags and a counterfactual ("if allowlisted, score ~24"), so a reviewer can challenge the model instead of trusting a number.
- **Triage helper**: `ack` turns reviewed findings into ack-file entries (fingerprint + reason) so the next run hides them without weakening the CI gate.
- **Campaign view**: `campaigns` groups saved findings by destination shared across distinct sources, optionally folding IPs into /24 or /64 and hostnames into their parent domain.

## Install

```shell
pip install -e .
```

## Usage

```shell
# Analyze a CSV of proxy logs (comma/semicolon/tab auto-detected, .gz supported)
beacon-hunter analyze ./logs/proxy.csv --format csv

# Let the extension decide the parser (.csv/.json/.jsonl/.log, .gz transparent)
beacon-hunter analyze ./logs/*.csv.gz ./logs/conn.log --format auto

# Analyze several files at once
beacon-hunter analyze ./logs/day1.csv.gz ./logs/day2.csv.gz --format csv

# Analyze Zeek conn.log
beacon-hunter analyze ./logs/conn.log --format zeek

# AWS VPC Flow Logs (space-separated header) and Palo Alto CSV exports
beacon-hunter analyze ./logs/vpc-flow.log --format csv
beacon-hunter analyze ./logs/paloalto.csv --format csv

# With a baseline and a config
beacon-hunter analyze ./logs/proxy.csv --baseline ./baseline.json --config ./beacon-hunter.yaml

# JSON / SARIF / HTML output
beacon-hunter analyze ./logs/proxy.csv -f json -o findings.json
beacon-hunter analyze ./logs/proxy.csv -f sarif -o findings.sarif
beacon-hunter analyze ./logs/proxy.csv -f html -o report.html
beacon-hunter analyze ./logs/proxy.csv -f markdown -o report.md
beacon-hunter analyze ./logs/proxy.csv -f csv -o findings.csv

# Gate: fail if any finding scores above 70
beacon-hunter analyze ./logs/proxy.csv --min-score 70

# Show only the top 5 findings in the table
beacon-hunter analyze ./logs/proxy.csv --top 5

# Gate by confidence: only fail on high-confidence findings
beacon-hunter analyze ./logs/proxy.csv --min-score 70 --fail-on high

# Suppress a known-good destination without editing the config
beacon-hunter analyze ./logs/proxy.csv --allow "*.microsoft.com" --allow 10.0.0.0/8

# Hide matching findings from this run only (regex on src and dst)
beacon-hunter analyze ./logs/proxy.csv --exclude "^10\.0\.0\.0/8$" --exclude "test-hosts?\."

# Analyze a window only, in your local office hours, ignoring duplicate rows
beacon-hunter analyze ./logs/*.csv --format auto --since 2026-12-01T00:00:00Z --until 2026-12-02T00:00:00Z --tz Europe/Madrid --dedupe

# Validate a config before a hunt (unknown keys and bad values fail loudly)
beacon-hunter config-check --config ./beacon-hunter.yaml

# Tune detection from the CLI
beacon-hunter analyze ./logs/proxy.csv --min-samples 8 --cv-threshold 0.15

# Jitter tolerance and IOC flagging (inline or from a file)
beacon-hunter analyze ./logs/proxy.csv --jitter-tolerance 0.25 --ioc evil.example.com --ioc "*.bad-domain.com"
beacon-hunter analyze ./logs/proxy.csv --ioc-file ./threat_intel/iocs.txt

# Verify the installation works end-to-end (synthetic scenarios)
beacon-hunter selftest

# Feed a dashboard: Prometheus textfile metrics for this run
beacon-hunter analyze ./logs/proxy.csv --metrics-out /var/lib/node_exporter/textfile/beacon.prom

# Re-render a saved JSON report into any format without re-running detection
beacon-hunter report findings.json -f html -o report.html

# Explain why a finding scored what it scored (per-signal points + counterfactual)
beacon-hunter explain findings.json --id BH-0003

# NDJSON (one finding per line) for SIEM/shipper pipelines
beacon-hunter analyze ./logs/proxy.csv -f ndjson -o findings.ndjson

# Acknowledge reviewed findings so later runs hide them (writes ack.json)
beacon-hunter ack findings.json --min-score 70 --reason "known SaaS" -o ack.json

# Group findings by destination shared across several hosts (campaign view)
beacon-hunter campaigns findings.json --relax -f markdown -o campaigns.md

# Exclude known destinations from a YAML/JSON allowlist (recorded as suppressed)
beacon-hunter analyze ./logs/proxy.csv --allowlist ./allowlist.yml -f json -o findings.json

# Build a baseline of known destinations from a saved report
beacon-hunter baseline --input findings.json --output baseline.yml

# Warn only about destinations not present in that baseline
beacon-hunter analyze ./logs/proxy.csv --baseline baseline.yml

# Build a baseline from historical telemetry
beacon-hunter baseline ./logs/clean.csv --format csv -o baseline.json

# DNS beaconing analysis
beacon-hunter analyze-dns ./logs/dns.csv --format csv --min-score 60 -o dns_findings.json
beacon-hunter analyze-dns ./logs/dns.log --format auto --fail-on high

# Streaming / incremental (tail -f style) with rolling window
beacon-hunter analyze-stream ./logs/proxy.csv --format csv --min-score 70 --poll 2 --window-seconds 3600
```

## Documentation

- [Architecture](docs/architecture.md): pipeline, data model, invariants and test layers.
- [Tuning guide](docs/tuning.md): signal weights, confidence rules, workflow and pitfalls.
- [Recipes](docs/recipes.md): webhook forwarding, SIEM/NDJSON, Prometheus, cron and CI gates.
- [Security policy](SECURITY.md) and [threat model notes](SECURITY.md#threat-model-what-this-tool-defends-against).

## Quickstart (60 seconds)

```shell
# 1. Confirm the installation works (no input files needed)
beacon-hunter selftest

# 2. Analyze the bundled sample proxy log
beacon-hunter analyze examples/sample_telemetry.csv --format csv

# 3. Jitter-tolerant detection and the DNS module
beacon-hunter analyze examples/sample_jitter.csv --format csv
beacon-hunter analyze-dns examples/sample_dns.csv --format csv
```

Bundled samples and what they demonstrate (`examples/`):

| File | Demonstrates | Result on defaults |
|------|--------------|--------------------|
| `sample_telemetry.csv` | Fixed 60 s beacon to an unknown C2 domain next to normal traffic | `evil-c2.example.com` 80.5 (B, medium) |
| `sample_jitter.csv` | Beacon whose interval varies +/-15% (evades strict CV) | `jitter-c2.example.com` 84.5 (B, medium) |
| `sample_highjitter.csv` | Traffic too irregular to call a beacon | `highjitter-c2.example.com` 56.5 (D, low) |
| `sample_dns.csv` | Periodic DNS queries with long, high-entropy labels | `evil-dga.com` 100.0 (high, DGA signals) |
| `sample_http_beacon.csv` | Periodic POSTs with identical status code and payload | `http-beacon.example.com` 84.5 (B, medium, request_uniformity 100) |

Scores are heuristics: they rank investigation candidates, they are not proof.

False positives that remain: novel C2 that rotates method or payload per request, destinations not yet in the allowlist/baseline, and legitimate long or hyphenated hostnames (CDNs, SaaS) that trip `suspicious_hostname`. Allowlist or baseline known destinations; first-seen destinations still need triage.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Analysis completed and no finding met the gate (`--min-score` + `--fail-on`), or `--fail-on none` was used. |
| `1` | At least one finding met the gate (useful for CI/SOC automation). |
| `2` | Usage error (Click), e.g. a path that does not exist. |
| `3` | No valid events were parsed (broken export, wrong format). Use `--allow-empty` to treat this as success. |

Importantly, `--fail-on none` reports findings but always exits `0`, and
`--min-score` also filters what is written to reports.

## Triage: acknowledging findings

Every finding carries a stable `fingerprint` (the same value SARIF uses for
`partialFingerprints`). It depends only on the flow (`src|dst|port|proto`), so
it survives score changes and re-runs.

```json
{
  "suppressed": [
    {"fingerprint": "3f9c2a7d1b4e5061", "reason": "known SaaS agent, ticket SOC-123"}
  ],
  "noise": {"8a1b2c3d4e5f6071": "backup scheduler"}
}
```

```shell
beacon-hunter analyze ./logs/proxy.csv --ack-file ./ack.json
```

Acknowledged findings are left out of reports and of the CI gate, and the run
prints how many were hidden. A list of bare fingerprints is also accepted.

## Configuration

Create `beacon-hunter.yaml`:

```yaml
min_score: 70

# Known-good destinations (exact, *.suffix, or CIDR such as 10.0.0.0/8)
allowlist:
  - "*.microsoft.com"
  - "*.google.com"
  - "*.cloudflare.com"

# Internal IOC reputation (raises confidence/score when matched)
ioc_domains:
  - "*.known-bad.example"
ioc_ips: []

# Baseline / detection tuning
baseline_window_days: 7
min_samples: 5
periodicity_cv_threshold: 0.20
jitter_tolerance: 0.20        # +/-20% interval jitter still counts as periodic
jitter_min_ratio: 0.70        # at least 70% of intervals within tolerance
volume_anomaly_ratio: 3.0

# Timestamps are stored in UTC; this timezone defines "business hours".
# IANA name (needs tzdata on Windows, installed automatically), offset, or UTC.
timezone: "Europe/Madrid"

# Business-hours window for the time-window signal (local hour)
business_hours_start: 8
business_hours_end: 18
business_days: [0, 1, 2, 3, 4]  # Mon-Fri

# DNS beaconing heuristics
dns_long_subdomain_len: 30
dns_entropy_threshold: 3.5
dns_min_unique_subdomains: 10

# Streaming
stream_poll_seconds: 2.0
stream_window_seconds: 3600
```

## How detection works

1. **Ingest**: parse telemetry into normalized events (timestamp, src, dst, port, proto, bytes, user-agent, ...).
2. **Group**: aggregate events by (src_ip, dst, dst_port, proto).
3. **Periodicity**: compute intervals between consecutive events; calculate mean, std, coefficient of variation (CV). Low CV = strict periodic. A configurable jitter tolerance and autocorrelation catch jittered beacons.
4. **Context signals**: allowlist/baseline novelty (including "new destination from this host"), IOC reputation, user-agent novelty, unusual port, volume anomaly, interval deviation vs baseline, burst-then-silence, small payload, business-hours window, and request uniformity (method/status/payload).
5. **Score & confidence**: weighted combination of signals into a 0-100 score plus a confidence label (high/medium/low) that combines periodicity, score, and IOC reputation. Signals that cannot be evaluated (no baseline, no user-agent data) are reported as `applicable: false` and excluded from the average, so missing context never lowers an otherwise strong detection.
6. **DNS module**: groups DNS queries by (src, base domain) and flags periodic + DGA-like patterns (long/high-entropy subdomains, many unique subdomains).
7. **Report**: findings with evidence (timestamps, intervals, per-signal score breakdown, ATT&CK tags) as table/JSON/SARIF/HTML/CSV/Markdown.

## Detection quality

`tests/test_accuracy.py` runs a labelled synthetic benchmark at default settings:
14 beacons (fixed and +/-20% jittered), 10 random-traffic hosts, and 2 allowlisted
periodic services. It asserts **100% beacon recall, zero noise false positives and
zero allowlist false positives**, so a scoring change that trades away precision
for recall fails CI.

## Project layout

```text
beacon-hunter/
  beacon_hunter/
    cli.py                 # analyze / analyze-dns / analyze-stream / baseline / report / ack / explain / campaigns / selftest / config-check
    campaigns.py           # shared-infrastructure campaign correlation
    suppress.py            # stable fingerprints and ack-file suppression
    config.py              # incl. CIDR-aware allowlist/IOC matching
    mitre.py               # heuristic ATT&CK mapping (never changes scores)
    ingest/                # csv, json/jsonl, zeek
    baseline/              # baseline learning (per-source known dsts)
    detection/             # periodicity (jitter+autocorr), signals, scoring, dns_beacon
    reporting/             # console, json, dns, sarif, html dashboard, markdown, csv
  tests/
  examples/
  docs/                    # architecture, tuning and integration recipes
  scripts/                 # standalone, opt-in webhook forwarder
  .github/workflows/ci.yml   # lint, format, tests 3.9-3.12, coverage, package
  .github/workflows/release.yml  # tag -> audit, build, GitHub release
  SECURITY.md / CONTRIBUTING.md / CODE_OF_CONDUCT.md / CHANGELOG.md
  LICENSE / CITATION.cff
```

## Docker

```shell
docker build -t beacon-hunter .
docker run --rm beacon-hunter selftest
# analyze a mounted log directory (read-only)
docker run --rm -v "$PWD/logs:/logs:ro" beacon-hunter analyze /logs/proxy.csv --format csv --min-score 70
```

The image runs as an unprivileged user and performs no network calls.

## Development

```shell
pip install -e ".[dev]"
pre-commit install   # ruff lint + trailing whitespace / EOF / YAML checks on commit
ruff check .
pytest -q
```

## Contributing

PRs welcome. Run tests:

```shell
pip install -e ".[dev]"
pytest
```

## Publicar una versión

1. Actualiza la versión en `pyproject.toml`.
2. Actualiza `CHANGELOG.md`.
3. Ejecuta las comprobaciones: `ruff check .`, `ruff format --check .`, `mypy beacon_hunter`,
   `pytest --cov=beacon_hunter --cov-fail-under=85`.
4. Commit y push a `main`.
5. Crea y sube el tag: `git tag v<version> && git push origin v<version>`.
6. El workflow `release.yml` comprueba la versión contra `pyproject.toml`,
   construye wheel y sdist, y crea la release de GitHub con ambos artefactos.

## Limits

- Detection is heuristic: scores rank investigation candidates, they are not proof.
- Only analyzes telemetry you are authorized to access; no network capture.
- Streaming mode uses a rolling window; very long gaps may be missed.

## License

MIT
