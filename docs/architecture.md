# Architecture

Beacon Hunter is a single-process, offline CLI. Everything below is designed
around three constraints:

1. **No network access.** The tool never resolves, connects, or uploads. The
   only network-capable code lives in `scripts/forward_ndjson.py`, which is a
   separate, opt-in example you run yourself.
2. **Untrusted telemetry.** Log fields are attacker-influenced: they can contain
   ANSI escapes, control characters, bidi overrides, huge strings or invalid
   encodings. They are sanitized at the rendering boundary (`beacon_hunter/safe.py`).
3. **Predictable output.** The same input and config always produce the same
   scores, fingerprints and ordering. There is no randomness and no wall-clock
   dependency in scoring.

## Pipeline

```
              ┌──────────────┐
  files ─────▶│ loader       │  gzip transparent, size caps, format auto-detect
  (.csv/.json │              │  (csv / json / jsonl / zeek / dns)
   /.log/.gz) └──────┬───────┘
                     ▼
              ┌──────────────┐
              │ parser       │  per-format column aliases, delimiter detection,
              │              │  CRLF/#separator handling, tolerant row coercion
              └──────┬───────┘
                     ▼
              ┌──────────────┐
              │ normalize    │  canonical_host (IPv4/IPv6/case), timestamp
              │              │  parsing, --since/--until, --dedupe
              └──────┬───────┘
                     ▼
              ┌──────────────┐
              │ group        │  (src, dst, port, proto) buckets
              └──────┬───────┘
                     ▼
        ┌────────────┴─────────────┐
        ▼                          ▼
  periodicity               DNS analyzer (analyze-dns)
  (interval stats,          (query intervals, DGA-like
   CV, jitter, autocorr)     subdomain entropy/volume)
        ▼                          ▼
  signals (10 weighted)      DNS signals
        ▼                          ▼
  score + confidence         score + confidence
        └────────────┬─────────────┘
                     ▼
        fingerprints ─▶ ack suppression ─▶ --exclude regex
                     ▼
     renderers: table, JSON, NDJSON, SARIF, CSV, Markdown, HTML,
                Prometheus textfile
                     ▼
     gate: --min-score / --fail-on, exit 0/1/2/3
```

`analyze-stream` reuses the same detection core: a `LineTailer` follows a growing
file, feeds a rolling window, and alerts only for new findings.

## Modules

| Path | Responsibility |
| --- | --- |
| `beacon_hunter/cli.py` | Click commands, option validation, report dispatch, exit codes |
| `beacon_hunter/config.py` | Config dataclass, YAML loading, allowlist/IOC matching (globs + CIDR), timezone resolution |
| `beacon_hunter/ingest/` | CSV, JSON/JSONL, Zeek conn.log and dns.log parsers + normalization |
| `beacon_hunter/detection/periodicity.py` | Intervals, CV, jitter ratio, autocorrelation, interval grid |
| `beacon_hunter/detection/signals.py` | The signal set, business-hours logic, per-signal evidence |
| `beacon_hunter/detection/scoring.py` | Weighted score, boosts, confidence, `Finding` serialization |
| `beacon_hunter/detection/dns_beacon.py` | DNS beaconing and DGA-style heuristics |
| `beacon_hunter/baseline/` | Baseline build/load and lookup helpers |
| `beacon_hunter/campaigns.py` | Groups findings by shared destination infrastructure |
| `beacon_hunter/suppress.py` | Stable fingerprints and ack-file suppression |
| `beacon_hunter/reporting/` | Console, JSON, NDJSON, SARIF, CSV, Markdown, HTML, metrics |
| `beacon_hunter/safe.py` | Central sanitization (`clean`) used by every renderer |
| `beacon_hunter/stream.py` | Bounded line tailer with rotation handling |
| `beacon_hunter/selftest.py` | Six synthetic end-to-end scenarios |

## Data model

`Event` (normalized telemetry row):

| Field | Notes |
| --- | --- |
| `ts` | timezone-aware UTC datetime |
| `src_ip`, `dst` | canonicalized (`2001:DB8::1` → `2001:db8::1`, hostnames lowercased) |
| `dst_port`, `proto` | 0–65535, lowercased protocol |
| `bytes_sent`, `bytes_received` | non-negative ints |
| `user_agent`, `domain` | optional, sanitized on output |
| `group_key` | `(src, dst, port, proto)` |

`Finding`:

| Field | Notes |
| --- | --- |
| `finding_id` | `BH-0001…` per run, deterministic order |
| `score`, `grade`, `confidence` | 0–100, A–F, high/medium/low |
| `sample_count`, `first_seen`, `last_seen` | observation window |
| `periodicity` | mean/std/CV/min/max interval, grid, jitter ratio, autocorrelation |
| `signals` | per-signal score, weight, applicability, evidence |
| `mitre`, `fingerprint` | derived in `to_dict()` (not stored) |

Findings serialize with `to_dict()` and parse back with `Finding.from_dict()`,
which is what makes `report`, `explain` and `campaigns` work from saved JSON
without re-parsing telemetry.

## Invariants worth preserving

- **Sanitize once, at output.** Parsers keep raw-ish strings for matching;
  renderers call `clean()` / `escape()`. Do not interpolate telemetry into HTML,
  Markdown or Rich markup directly.
- **No `eval`, no `exec`, no dynamic imports, no shelling out.**
- **Bounded resources.** Input files have size caps unless streaming; the
  tailer bounds its buffer; JSON parsing rejects absurd nesting/size.
- **Empty input is an error (exit 3).** A truncated or wrong export must not
  look like "no beacons found".
- **Stable identity.** Fingerprints derive only from `(src, dst, port, proto)`,
  so re-running detection keeps ack state valid.
- **Allowlist dampening, not deletion.** Allowlisted destinations still appear
  with score × 0.3 so you can audit the allowlist itself.

## Extension points

- **New ingest format**: implement a parser in `ingest/` returning `Event`s, wire
  it into `_load_events`, export it from `ingest/__init__.py`.
- **New signal**: append a `Signal` in `compute_signals` with a weight, an
  `applicable` flag and human-readable evidence; update the weights table in
  `docs/tuning.md`.
- **New report format**: add a writer in `reporting/`, sanitize every field,
  and add a case in `_write_report`.

## Test layers

| Layer | Where | Guarantees |
| --- | --- | --- |
| Unit | `tests/test_*.py` | parsing, scoring, suppression, serialization |
| Fuzz/robustness | `tests/test_report_and_fuzz.py` | truncated gzip, corrupt JSONL, weird headers, huge fields |
| Labelled accuracy | `tests/test_accuracy.py` | fixed recall floor, zero noise false positives |
| E2E | `selftest` + CLI tests | real CSV/Zeek/DNS inputs produce expected findings and exit codes |
| Packaging | CI `package` job | wheel installs and runs outside the source tree |
