# Recipes

Copy-paste patterns for getting Beacon Hunter output where you need it. Beacon
Hunter never opens a network connection: every integration below either reads a
file it wrote or runs a separate tool you invoke yourself.

## Webhook / chat alert (opt-in, separate process)

```shell
beacon-hunter analyze logs/proxy.csv -f ndjson -o findings.ndjson

# Validate the NDJSON first (no network):
python scripts/forward_ndjson.py --url "https://example.invalid/hook" --dry-run < findings.ndjson

# Then forward one POST per finding:
export WEBHOOK_URL="https://example.invalid/hook"   # keep it out of shell history
python scripts/forward_ndjson.py --url "$WEBHOOK_URL" < findings.ndjson
```

`scripts/forward_ndjson.py` retries 5xx/429 responses with backoff and refuses
non-HTTP(S) URLs. It is intentionally outside the package so the detector stays
network-free.

Only forward findings you are allowed to share; they contain internal IPs and
hostnames.

## SOC ticket per finding

```shell
beacon-hunter analyze logs/proxy.csv -f ndjson --min-score 70 \
  | jq -c '{title: ("Beacon: " + .dst), body: .signals}' \
  | while read -r ticket; do create_ticket "$ticket"; done
```

`jq` examples:

```shell
# High-confidence destinations only
beacon-hunter analyze logs/proxy.csv -f ndjson --fail-on none | jq -r 'select(.confidence=="high") | .dst'

# One CSV line per finding for a spreadsheet
beacon-hunter analyze logs/proxy.csv -f ndjson | jq -r '[.dst,.src_ip,.score,.confidence] | @csv'
```

## SIEM ingestion

Send NDJSON to an HTTP Event Collector or a file watcher instead of polling JSON
arrays:

```shell
beacon-hunter analyze /var/log/proxy/*.csv --format auto \
  -f ndjson -o /var/spool/beacon/findings-$(date +%F).ndjson
```

Each line is a complete finding with `score`, `confidence`, `signals`, `mitre`
and `fingerprint`, so the SIEM can deduplicate on the fingerprint.

## Prometheus / Grafana

```shell
beacon-hunter analyze logs/proxy.csv \
  --metrics-out /var/lib/node_exporter/textfile/beacon.prom
```

The node_exporter textfile collector publishes it on the next scrape. Metrics
include findings by confidence, the top score and the suppressed count.

## Scheduled hunt with stable triage

```shell
#!/bin/sh
set -eu
cd /opt/beacon-hunter
beacon-hunter analyze /var/log/proxy/yesterday.csv.gz --format auto \
  --baseline baseline.json \
  --ack-file ack.json \
  --fail-on high \
  -f html -o reports/$(date +%F).html
```

Acknowledge noise once after review; later runs hide it and still exit non-zero
for new high-confidence beacons:

```shell
beacon-hunter ack reports/findings.json --min-score 70 --reason "known SaaS" -o ack.json
```

## CI gate for telemetry exports

```yaml
- name: Beacon gate
  run: |
    pip install beacon-hunter
    beacon-hunter analyze logs/*.csv --format auto \
      --min-score 75 --fail-on high -f sarif -o beacon.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: beacon.sarif
```

SARIF findings carry stable `partialFingerprints`, so Code Scanning keeps one
alert per source/destination pair instead of reopening duplicates.

## Campaign review across hosts

```shell
beacon-hunter analyze logs/day1.csv.gz -f json -o day1.json
beacon-hunter analyze logs/day2.csv.gz -f json -o day2.json
beacon-hunter campaigns day1.json day2.json --relax -f markdown -o campaigns.md
```

`--relax` groups IPv4 into /24, IPv6 into /64 and hostnames into their parent
domain; raise `--min-hosts` too if shared CDN ranges create noisy clusters.
