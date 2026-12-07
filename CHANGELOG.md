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

## [0.1.0] - 2026-12-05

### Added
- Initial release: CSV/JSON/Zeek ingest, periodicity (CV) detection, baseline
  learning, weighted context signals, 0–100 scoring with A–F grade, console/JSON/
  SARIF output, and `--min-score` CI gating.
