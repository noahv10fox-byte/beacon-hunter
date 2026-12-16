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
