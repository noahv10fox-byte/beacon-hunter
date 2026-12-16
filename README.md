# beacon-hunter

Beacon detection toolkit for identifying periodic C2-like network beacons
in flow logs and packet captures.

## Features

- Parse PCAP, Zeek, and Suricata logs into normalized flow records.
- Detect periodic beaconing with statistical signals (jitter, entropy,
  time-window, night activity, and volume).
- Score and rank candidate beacons with explainable per-signal weights.
- Export results as JSON, CSV, or HTML reports.
- CLI with `--threshold`, `--format`, and `--top` options.

## Installation

```bash
pip install beacon-hunter
```

Or from source:

```bash
pip install -e .
```

## Quick start

```bash
beacon-hunter analyze flows.json --threshold 0.6 --top 10
beacon-hunter report results.json --format html
```

## Signals

- `periodicity`: regular interval between connections.
- `jitter`: low variance in inter-arrival times.
- `entropy`: low payload/size entropy.
- `time_window`: activity concentrated in specific hours.
- `night_activity`: activity concentrated outside business hours (09:00-18:00).
- `weekend_activity`: activity concentrated on non-business days.
- `hour_concentration`: activity concentrated in a single hour of the day.
- `protocol_anomaly`: beaconing over a non-standard transport protocol.
- `low_jitter`: beaconing with near-zero interval variation.
- `fixed_session_duration`: beaconing in sessions of nearly identical duration.
- `volume`: consistent byte counts per beacon.

## Configuration

Thresholds and weights live in `beacon_hunter/config.py`. Override via
`--config path/to/config.toml`.

## License

MIT
