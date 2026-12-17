## 0.16.4 (2026-12-17)

- Detect gzip streams by magic bytes in `ingest.io_utils`, not only by `.gz` suffix.

## 0.16.3 (2026-12-17)

- Harden `safe.clean` to strip complete ANSI/OSC escape sequences and zero-width characters.

[0.16.2] - 2026-12-16

### Added
- New detection signal `raw_ip_destination`: flags beacons whose destination
  is a bare IP address rather than a hostname.

### Changed
- Bumped version to 0.16.2.

[0.16.1] - 2026-12-16

### Fixed
- Restore dev extra and valid pyproject metadata.

[0.16.0] - 2026-12-16

### Added
- New detection signal `fixed_session_duration`: flags beacons that reconnect
  in sessions of nearly identical duration.
- Tests for the new signal in `tests/test_fixed_session_duration.py`.

### Changed
- Bumped version to 0.16.0.

[0.15.0] - 2026-12-16

### Added
- New detection signal `low_jitter`: flags beacons with near-zero interval variation.
- Tests for the new signal in `tests/test_low_jitter.py`.

### Changed
- Bumped version to 0.15.0.

[0.14.0] - 2026-12-16

### Added
- New detection signal `protocol_anomaly`: flags beacons over non-standard transport protocols.
- Tests for the new signal in `tests/test_protocol_anomaly.py`.

### Changed
- Bumped version to 0.14.0.

[0.13.0] - 2026-12-16

### Added
- New detection signal `hour_concentration`: flags beacons firing almost entirely
  within a single hour of the day.
- Tests for the new signal in `tests/test_hour_concentration.py`.

### Changed
- Bumped version to 0.13.0.

[0.12.0] - 2026-12-16

### Added
- New detection signal `weekend_activity`: flags beacons firing almost entirely
  on non-business days, complementing `night_activity`.

[0.11.0] - 2026-01-15

### Added
- New detection signal `night_activity`: flags beacons whose activity concentrates outside business hours (09:00-18:00), complementing `time_window`.
- Tests for the new signal in `tests/test_night_activity.py`.

### Changed
- Bumped version to 0.11.0.

[0.10.0] - 2025-12-01

### Added
- Threshold tuning via `--threshold`.

### Changed
- Bumped version to 0.10.0.
