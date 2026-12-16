# Changelog

## [0.9.0] - 2026-12-16

### Added
- `long_session` signal: a destination that keeps a long-lived session (30+
  events spanning at least 5 minutes) raises the score, so slow, persistent
  C2 channels stand out. Short or low-volume sessions stay neutral.

## [0.8.0] - 2026-12-15

### Added
- `data_exfiltration` signal: a destination that sends far more bytes than it
  receives raises the score (90 when nothing is received, 80 for a sent/received
  ratio of 10 or more, 50 for a ratio of 5 or more), so upload-only C2 and
  exfiltration traffic stand out even when the beacon shape is weak. Balanced,
  download-only and missing byte counters stay neutral.

## [0.7.0] - 2026-12-15

### Added
- `suspicious_ip` signal: raw public IP destinations raise the score because
  they bypass DNS and hostname-based detection.

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/), versioning uses
[SemVer](https://semver.org/).

## [0.6.0] - 2026-12-15

### Added
- `suspicious_hostname` signal: destination hostnames that look DGA-generated
  (long, high-entropy, digit- or hyphen-heavy, deeply nested) raise the score,
  so C2 domains are caught even without DNS telemetry. IP literals and normal
  hostnames are left inapplicable or score zero.
- JSON report `schema_version` is now `1.3` (new `suspicious_hostname` signal in
  the `signals` array).

### Changed
- Weights table in `docs/tuning.md` documents the new signal.

## [0.5.0] - 2026-12-13

### Added
- `--allowlist FILE` (YAML/JSON) for `analyze`: known destinations are removed
  from findings and recorded as `suppressed` with their reason in JSON reports.
- `baseline --input findings.json --output baseline.yml`: save current
  destinations with fingerprints; `--baseline baseline.yml` later warns only
  about destinations not present in that baseline.
- Clear errors for missing allowlist/baseline files, invalid YAML/JSON and
  malformed host entries.
- Session-aware periodicity: long gaps split a stream into sessions and the
  most periodic session is scored, so beacons that pause and resume are not
  drowned by their own silence. New `segment_sessions` helper
  (`split_sessions`/`detect_sessions` aliases) with session fields in JSON.

### Changed
- JSON report `schema_version` is now `1.2`.

## [0.4.0] - 2026-12-13

### Added
- `request_uniformity` signal: repeated HTTP method/status code and uniform
  payload size raise the score (scripted beacon), while varied telemetry lowers
  it. Applies only when method/status data is present.
- Top-level `schema_version` (`1.1`) in JSON and DNS JSON reports.
- `examples/sample_http_beacon.csv` demonstrating the new signal.

### Notes
- False positives remain: legitimate automated pollers that use a single HTTP
  method and status code with constant payload sizes (e.g. health checks) still
  score like beacons; allowlist or baseline them.

## [0.3.2] - 2026-12-08

### Fixed
- Streaming CSV mode now detects alternative delimiters (semicolon, tab, pipe
  and space) instead of assuming commas.
- Streaming Zeek mode honors `host`/`server_name` for destination grouping and
  the `#separator` directive.
- Object-valued JSON `user_agent` fields are coerced to text before signal
  computation instead of raising `TypeError`.
- Relaxed campaign grouping no longer collapses unrelated domains under bare
  public suffixes such as `co.uk` or `com.au`.
- Log rotation is detected through inode and prefix checks, so a replacement
  file larger than the previous offset no longer has its prefix skipped.
- `Finding.from_dict()` validates malformed numeric, periodicity and signal
  fields (including `NaN`/`Infinity`) instead of crashing or emitting invalid
  JSON.
- Malformed YAML config values (wrong type, unparseable number, invalid
  timezone offset, scalar where a list is expected) fall back to safe defaults
  instead of raising `TypeError`/`ValueError` during analysis.
- `parse_ts()` and related numeric helpers no longer raise `OverflowError` on
  pathologically large integers.
- Campaign Markdown output escapes `|` in destination names.

## [0.3.0] - 2026-12-07

### Added
- MITRE ATT&CK annotation on findings: conservative mapping to T1071 /
  T1071.001 / T1071.004, T1571, T1105 and T1568.002, surfaced in JSON, SARIF,
  CSV, Markdown, HTML and the console detail view. Mapping never alters scores.
- `summary` block in network and DNS JSON reports (findings by confidence, top
  source hosts/domains).
- Allowlist and IOC lists accept CIDR ranges (e.g. `10.0.0.0/8`); malformed
  entries are ignored instead of silently matching nothing.
- `selftest` command: six built-in synthetic scenarios (fixed beacon, jittered
  beacon, random noise, allowlist dampening, DNS DGA) as an install/health check.
- `--top N` to limit table output to the highest-scoring findings.
- `report` command to re-remeäw¨◊N∂—»ZÆ«.µ8^∂ä%jZﬁi‹´jtË≠Êù∂¶≠Êù∂ä%¢Îi∫ÿùÄx·∆M©âÈ]≤◊h∫⁄~«≠Îûton lists (`ioc_domains`, `ioc_ips`) and `--ioc` CLI flag.
- "New destination from this host" signal via per-source baseline destinations.
- DNS beaconing module (`analyze-dns`) detecting periodic queries plus DGA-like
  patterns (long/high-entropy subdomains, many unique subdomains). Includes a
  Zeek `dns.log` parser.
- Business-hours time-window signal for low-and-slow, workday-scoped beacons.
- HTML dashboard report (`-f html`): timeline, top destinations, per-finding
  drill-down.
- Markdown report output (`-f markdown`) for PR comments and tickets.
- Streaming/incremental mode (`analyze-stream`) that follows a growing log with
  a rolling window and real-time alerts.
- `py.typed` (PEP 561) marker and package data.
- CI workflow (ruff + pytest + coverage across Python 3.9-3.12).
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

## [0.1.0] - 2026-12-05

### Added
- Initial release: CSV/JSON/Zeek ingest, periodicity (CV) detection, baseline
  learning, weighted context signals, 0-100 scoring with A-F grade, console/JSON/
  SARIF output, and `--min-score` CI gating.
