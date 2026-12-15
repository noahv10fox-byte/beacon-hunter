# Changelog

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
- `report` command to re-render a saved findings JSON into any format without
  re-running detection (inputs larger than 256 MiB are refused).
- Periodicity metadata exposes interval min/max and a scheduler-grid hint
  (`grid=60s`) in JSON, SARIF and the console detail view.
- `--format auto` infers CSV/JSON/Zeek from the file extension (`.gz` aware).
- `--exclude REGEX` to hide matching findings for a single run without editing
  the config or the acknowledgement file.
- Stable finding fingerprints (`fingerprint` in JSON, SARIF `partialFingerprints`)
  and `--ack-file` suppressions to hide already-triaged noise from reports and
  from the CI gate.
- `--since`/`--until` analysis windows and `--dedupe` for overlapping logs.
- `config-check` command: prints effective settings, rejects unknown keys and
  out-of-range values (min_samples, jitter tolerance, business hours, timezone).
- `explain` command: per-signal contribution points, ATT&CK tags and a
  counterfactual score if the destination were allowlisted.
- `ack` command: turns a findings JSON into ack-file entries (fingerprint +
  reason + destination) and merges with an existing ack file.
- `campaigns` command: groups saved findings by shared destination
  infrastructure across distinct sources; `--relax` folds IPv4 into /24, IPv6
  into /64 and hostnames into their parent domain.
- `docs/architecture.md`, `docs/tuning.md` and `docs/recipes.md`, plus a
  standalone opt-in `scripts/forward_ndjson.py` webhook forwarder (the detector
  itself stays network-free).
- NDJSON output (`-f ndjson`) for line-oriented SIEM/shipper pipelines.
- `--metrics-out` Prometheus textfile metrics (findings by confidence, top score,
  suppressed count) for dashboards and alerting.
- Labelled synthetic accuracy gate (`tests/test_accuracy.py`): 14 beacons,
  10 noise hosts, 2 allowlisted services; asserts no noise or allowlist hits.
- Dashboard screenshot (`docs/dashboard.png`) in the README.
- Coverage gate (80%) in CI, a tag-triggered release workflow (pip-audit,
  build, twine check, GitHub release), `CODE_OF_CONDUCT.md`, `CITATION.cff`,
  `.editorconfig` and README badges.
- Code is formatted with `ruff format` and CI enforces it; `.gitattributes`
  normalizes line endings; Dependabot tracks pip and Actions updates.
- `--allow` on `analyze`/`analyze-dns` to allowlist destinations inline, and
  `--fail-on`/`--top` on `analyze-dns` for parity with `analyze`.
- `selftest` gains a CSV ingest round-trip scenario, and the package metadata
  now uses PEP 639 license expressions (wheel ships the LICENSE file).
- Docker image (non-root, `selftest` as default command), `.dockerignore`,
  pre-commit hooks, issue/PR templates, and a packaging CI job.

### Added
- Out-of-the-box parsing for AWS VPC Flow Logs (space-delimited), Palo Alto and
  Cloudflare-style CSV exports: header normalization ("Source address",
  "Receive Time") and many more column synonyms.

### Changed
- Business-hours signal now evaluates timestamps in a configurable timezone
  (`timezone:` in config, `--tz` on the CLI, IANA name or fixed offset) instead
  of implicitly using UTC. On Windows the `tzdata` package is installed so IANA
  names resolve.
- IPv4/IPv6 peers are canonicalized on ingest, so `2001:DB8::1` and
  `2001:db8:0:0::1` are one peer instead of two weak findings.
- Scoring excludes signals it could not evaluate (no baseline, no user-agent
  data) via an `applicable` flag, so missing context no longer dilutes a strong
  detection. A clean periodic beacon now reaches high confidence without a
  baseline; random traffic stays low.
- Signal serialization records `applicable` for auditing and round-trips
  through `report`.

### Fixed
- Streaming mode no longer loses or corrupts events that arrive split across
  polls: `LineTailer` buffers partial lines, resets on truncation/rotation, and
  bounds memory for files without newlines.
- Streaming alerts escape log-derived fields (Rich markup / terminal escapes).
- CSV parsing no longer aborts on a single cell longer than the stdlib 128 KiB
  field limit, and a header with unnamed (empty) columns no longer crashes.
- Zeek parsing strips CRLF line endings and honours `#separator`, so Windows
  copies of `conn.log`/`dns.log` no longer pollute fields with `\n`.
- Corrupt/truncated `.gz` inputs, deeply nested JSON documents and malformed
  JSONL lines are tolerated instead of raising, keeping all successfully parsed
  events.
- DNS JSON output is sanitized and never emits `NaN`/`Infinity` (invalid JSON).
- Baseline files with hostile/corrupt values (strings where numbers/lists are
  expected, `NaN`, bad timestamps) load safely.
- Empty or unreadable input now exits with code 3 instead of 0, so a broken log
  export cannot pass CI silently (`--allow-empty` restores the old behaviour).
- SARIF results carry `partialFingerprints`, letting GitHub code scanning track
  the same flow across runs instead of reopening duplicate alerts.
- Ports outside 0-65535 are discarded instead of being treated as unusual ports.
- Windows console output is UTF-8 when attached to a terminal, so tables no
  longer show mojibake; redirected output keeps the caller's encoding.
- ISO-8601 timestamp parsing uses the C `fromisoformat` fast path first
  (measured ~3.8x faster than the previous strptime loop), and JSON ingest
  builds one lowercase key map per object instead of rescanning per field.

## [0.2.1] - 2026-12-06

### Added
- CSV report output (`-f csv`) with spreadsheet formula-injection protection
  (CWE-1236) for SOC/spreadsheet workflows.
- JSONL ingest is streamed line-by-line (with a per-line size cap) and whole-file
  JSON is guarded by a 256 MiB limit to avoid memory exhaustion.
- `--fail-on {none,low,medium,high}` CI gate that fails only at/above a confidence
  level (combines score + confidence).
- Transparent `.gz` decompression for CSV/JSON/Zeek inputs (gzip-bomb guarded).
- CSV delimiter auto-detection (comma, semicolon, tab, pipe).
- Multiple input files per run for `analyze`, `analyze-dns`, and `baseline`.
- CLI overrides `--min-samples` and `--cv-threshold`.
- `--ioc-file` to load IOCs from a text file (one per line, `#` comments).
- Fuzz-style tests over random telemetry; fixed `to_int` crashing on
  `inf`/`-inf`/`nan`/overflowing floats.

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
- `tests/test_security.py` covers terminal/HTML/Markdown/JSON injection.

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
