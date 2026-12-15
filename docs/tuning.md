# Tuning guide

Beacon Hunter scores every `(source, destination, port, protocol)` group from
0 to 100. The score ranks **investigation candidates**; it is not proof of
compromise. This guide explains how the number is built and how to tune it
without flooding a SOC.

## How the score is computed

1. **Weighted average of the evaluable signals.** A signal that cannot be
   computed (for example `user_agent_novelty` with no user-agent data) is marked
   *not evaluated* and excluded from the denominator instead of dragging the
   score down.
2. **Boosts.** Strong periodicity adds **+20**; jittered periodicity adds
   **+12**. Extra samples add `min(15, (samples - min_samples) × 1.5)`.
3. **Allowlist dampening.** If the destination is allowlisted the final score is
   multiplied by **0.3** (a perfect 100 becomes 30).
4. **Clamp** to 0–100.

`beacon-hunter explain findings.json` prints each signal's contribution and the
counterfactual score, which is the fastest way to understand a surprising number.

## Signals and default weights

| Signal | Weight | Fires when |
| --- | --- | --- |
| `periodicity` | 0.30 | CV below threshold, jitter ratio above `jitter_min_ratio`, or autocorrelation peak |
| `destination_novelty` | 0.20 | destination not allowlisted/known (70), or new for this source versus baseline (90) |
| `ioc_match` | 0.10 | destination matches the internal IOC list |
| `user_agent_novelty` | 0.08 | user-agent absent from the baseline |
| `unusual_port` | 0.08 | destination port outside `common_ports` |
| `volume_anomaly` | 0.07 | bytes far from the baseline for that destination |
| `interval_deviation` | 0.07 | mean interval differs from the baseline's |
| `burst_pattern` | 0.05 | many events in a short window followed by silence |
| `small_payload` | 0.05 | small, uniform request/response sizes |
| `time_window` | 0.05 | communication concentrated outside business hours |
| `request_uniformity` | 0.08 | repeated HTTP method/status code and uniform payload size (scripted beacon) |
| `suspicious_hostname` | 0.06 | destination hostname that looks DGA-generated (long, high-entropy, digit- or hyphen-heavy, deeply nested) |
| `suspicious_ip` | 0.06 | destination is a raw public IP address outside private and reserved ranges |
| `data_exfiltration` | 0.06 | sent/received byte ratio of 5 or more (90 points when nothing is received, 80 for 10x or more, 50 for 5x or more) |

Business hours use `business_hours_start`, `business_hours_end`,
`business_days` **in the configured timezone** (`timezone:` or `--tz`).

## Confidence

| Confidence | Rule |
| --- | --- |
| high | IOC match **and** periodic, or score ≥ 85 **and** periodic |
| medium | score ≥ 70 with periodicity or IOC; otherwise score ≥ 70 |
| low | everything else |

`--fail-on {none,low,medium,high}` gates CI on this label, so a high score with
weak periodicity still fails only at `medium`/`low`.

## Recommended workflow

1. **Baseline first.**
   ```shell
   beacon-hunter baseline ./logs/clean-week.csv -o baseline.json
   ```
   Use a week you consider clean. The baseline lowers `destination_novelty` for
   destinations the environment already talks to, which is the single biggest
   false-positive reducer.
2. **Allowlist what you trust**, not what you dislike:
   ```shell
   beacon-hunter analyze ./logs/proxy.csv --allow "*.microsoft.com" --allow 10.0.0.0/8
   ```
   CIDR and globs are supported in the config file and on the command line.
3. **Inspect the top of the list.**
   ```shell
   beacon-hunter analyze ./logs/proxy.csv --top 10
   beacon-hunter explain findings.json --id BH-0003
   ```
4. **Acknowledge noise once**, then keep the gate meaningful:
   ```shell
   beacon-hunter ack findings.json --reason "ticketing SaaS"   # or edit the ack file
   beacon-hunter analyze ./logs/proxy.csv --ack-file ack.json --fail-on high
   ```
5. **Gate in CI** on high confidence rather than raw score:
   ```shell
   beacon-hunter analyze ./logs/*.csv --format auto --min-score 70 --fail-on high
   ```

## Parameters that matter

| Option | Default | Raise it when | Lower it when |
| --- | --- | --- | --- |
| `--min-samples` | 5 | short-lived or very noisy exports create phantom patterns | you need to catch brief beacons (accepting more noise) |
| `--cv-threshold` | 0.20 | legitimate pollers are flagged | jittered beacons are missed |
| `--jitter-tolerance` | 0.20 | ±jittered beacons are missed | deterministic pollers are the norm |
| `--jitter-min-ratio` | 0.70 | a single outlier interval breaks detection | too many near-periodic applications fire |

Check any change with `config-check` before a hunt; it rejects unknown keys and
out-of-range values.

## Pitfalls

- **Proxies aggregate many clients.** Group keys use the proxy's source IP, so
  per-client periodicity is flattened. Analyze raw endpoint or firewall logs
  when you need per-host attribution.
- **NAT and DHCP reuse** can merge unrelated hosts. Prefer device identifiers or
  shorter windows.
- **CDNs and shared hosting** make `destination_novelty` noisy; baseline them or
  allowlist the CDN ranges you trust.
- **Very short windows** (< 6 samples) cannot distinguish a beacon from a retry
  loop. Use `--min-samples` and treat low-confidence results as leads.
- **Timezone drift** silently breaks `time_window`. Set `timezone:` explicitly
  if your logs are not UTC and run `--tz` consistently.
- **Numerical scores are relative.** Compare runs with the same config; a score
  of 70 with a baseline is not the same evidence as 70 without one.
