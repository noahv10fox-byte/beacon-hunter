# Example data

Small, synthetic telemetry files for trying Beacon Hunter without touching real
logs. Every file is safe to commit and contains no real infrastructure.

| File | What it shows |
|------|---------------|
| `sample_telemetry.csv` | A fixed 60-second beacon to an unknown domain, plus normal browsing (should flag the beacon, not the rest). |
| `sample_jitter.csv` | A beacon whose interval varies by about +/-15%, which a strict coefficient-of-variation check misses. |
| `sample_highjitter.csv` | Irregular traffic that looks periodic at a glance but is not a beacon (should stay low). |
| `sample_dns.csv` | Periodic DNS queries with long, high-entropy, unique subdomains under one base domain (DGA-like). |
| `beacon-hunter.yaml` | Example configuration: allowlist, IOC lists, tuning knobs. |

Try them from the repository root:

```shell
python -m beacon_hunter.cli analyze examples/sample_telemetry.csv --format csv
python -m beacon_hunter.cli analyze examples/sample_jitter.csv --format csv
python -m beacon_hunter.cli analyze-dns examples/sample_dns.csv --format csv
python -m beacon_hunter.cli analyze examples/sample_telemetry.csv --format csv   --config examples/beacon-hunter.yaml
```
