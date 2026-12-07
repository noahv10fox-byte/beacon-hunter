# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/), versioning uses
[SemVer](https://semver.org/).

## [0.2.0] - 2026-12-06

### Added
- Jitter-tolerant beacon detection: configurable `jitter_tolerance` /
  `jitter_min_ratio`, within-tolerance interval ratio, and autocorrelation peak.
- Confidence classification (`high`/`medium`/`low`) on every finding, combining
  score, periodicity, and IOC reputation.
- Internal IOC reputation lists (`ioc_domains`, `ioc_ips`) and `--ioc` CLI flag.
- "New destination from this host" signal via per-source baseline destinations.
- DNS beaconing module (`analyze-dns`) detecting periodic queries plus DGA-like
  patterns (long/high-entropy subdomains, many unique subdomains). Includes a
  Zeek `dns.log` parser.
- Business-hours time-window signal for low-and-slow, workday-scoped beacons.
- HTML dashboard report (`-f html`): timeline, top destinations, per-finding drill-down.
- Markdown report output (`-f markdown`) for PR comments and tickets.
- Streaming/incremental mode (`analyze-stream`) that follows a growing log with a
  rolling window and real-time alerts.
- `py.typed` (PEP 561) marker and package data.
- CI workflow (ruff + pytest + coverage across Python 3.9–3.12).
- `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `LICENSE`.

### Changed
- More robust CSV/Zeek parsing: malformed/float/blank numeric fields are coerced
  instead of dropping the whole event.
- Reports use the package `__version__` instead of hardcoded strings.
- CSVs/DNS reports include the `confidence` field.
- Reduced dead code (removed unused utilities and helpers).

### Fixed
- Version drift between `__init__.py`, JSON, and SARIF reports.
- Missing `Optional` import in the JSON ingester annotation.
- Duplicate docstring in the SARIF writer.
- DNS findings now respect the allowlist to avoid flagging known-good periodic
  resolution.
- `parse_ts` no longer crashes on `NaN`/`inf`/out-of-range epochs (returns None).
- Non-dict or syntactically invalid YAML configs no longer crash; numeric config
  values given as strings are coerced, and invalid config yields a clean CLI error.
- Directory paths passed as telemetry/config/baseline are rejected cleanly instead
  of raising `IsADirectoryError`; corrupt baseline JSON gives a clean CLI error.
- Streaming mode tolerates the log file being rotated/deleted mid-run.
- Rich console output escapes destination/host/user-agent fields to prevent
  terminal markup injection from untrusted telemetry.
- `Event.group_key` and business-hours signal tolerate a missing proto/timestamp.
- JSON ingest now parses float-string numbers (e.g. `"443.0"`) consistently.

## [0.2.1] - 2026-12-06

### Added
- CSV report output (`-f csv`) with spreadsheet formula-injection protection
  (CWE-1236) for SOC/spreadsheet workflows.
- JSONL ingest is now streamed line-by-line (with per-line size cap) and whole-file
  JSON is guarded by a 256 MiB limit to avoid memory exhaustion.
- `--fail-on {none,low,medium,high}` CI gate that fails only at/above a confidence
  level (combines score + confidence).
- Transparent `.gz` decompression for CSV/JSON/Zeek inputs (gzip-bomb guarded).
- CSV delimiter auto-detection (comma, semicolon, tab, pipe).
- Multiple input files per run for `analyze`, `analyze-dns`, and `baseline`.
- CLI overrides `--min-samples` and `--cv-threshold`.
- `report` command to re-render a saved findings JSON into any output format
  (HTML/JSON/SARIF/Markdown/CSV/table) without re-running detection.
- `--ioc-file` to load IOCs from a text file (one per line, `#` comments).
- Fuzz-style tests over random telemetry; fixed `to_int` crashing on
  `inf`/`-inf`/`nan`/overflowing floats.
- `selftest` command: runs five built-in synthetic scenarios (fixed beacon,
  jittered beacon, random noise, allowlist dampening, DNS DGA) and exits non-zero
  on failure — a quick install/health check.
- `--top N` to limit table output to the highest-scoring findings.
- JSON report now includes a `summary` block with findings by confidence and the
  top source hosts by max score.
- Findings now carry a conservative MITRE ATT&CK mapping (T1071 / T1071.001 /
  T1071.004, T1571, T1105, T1568.002) surfaced in JSON, SARIF, CSV, Markdown,
  HTML and the console detail view.
- Allowlist and IOC lists accept CIDR ranges (e.g. `10.0.0.0/8`).
- DNS JSON output is sanitized, never emits `NaN`/`Infinity`, and includes a
  `summary` block (by confidence, top sources, top domains).
- Repository polish: `Dockerfile` (non-root, `selftest` default), `.dockerignore`,
  `.pre-commit-config.yaml`, and GitHub issue/PR templates.

### Security
- Central sanitizer (`beacon_hunter.safe.clean`) strips ANSI/OSC escape
  sequences, C0/C1 control characters, bidi overrides, collapses whitespace and
  caps field length for every value originating from telemetry.
- Console output escapes Rich markup and strips terminal escape sequences
  (blocks terminal escape / log injection from malicious hostnames/UA).
- HTML report HTML-escapes all dynamic cells and adds a restrictive
  Content-Security-Policy (`default-src 'none'`) plus `no-referrer`.
- Markdown report neutralizes link/image/HTML injection (escapes brackets,
  backticks, pipes, `*`, `_`, and `&`).
- JSON and SARIF reports sanitize string fields (defense in depth) while staying
  valid JSON.
- Added `tests/test_security.py` covering terminal/HTML/Markdown/JSON injection.

## [0.1.0] - 2026-12-05

### Added
- Initial release: CSV/JSON/Zeek ingest, periodicity (CV) detection, baseline
  learning, weighted context signals, 0–100 scoring with A–F grade, console/JSON/
  SARIF output, and `--min-score` CI gating.
