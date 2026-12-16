#!/usr/bin/env python3
"""Forward Beacon Hunter NDJSON findings to an HTTPS webhook.

Beacon Hunter itself makes no network connections. This standalone script is the
documented, opt-in way to ship findings to Slack, Teams, a SOAR playbook or your
own collector, and it is deliberately small so it can be reviewed before use.

Usage:
    beacon-hunter analyze logs/proxy.csv -f ndjson -o findings.ndjson
    export WEBHOOK_URL="https://example.invalid/hooks/abc"
    python scripts/forward_ndjson.py --url "$WEBHOOK_URL" < findings.ndjson
    python scripts/forward_ndjson.py --url "$WEBHOOK_URL" --dry-run < findings.ndjson

Exit codes: 0 all findings forwarded (or validated), 1 invalid input or a
permanent HTTP failure, 2 bad arguments.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "beacon-hunter-forwarder/1.0"


def _validated_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise argparse.ArgumentTypeError("--url must be an http(s) URL")
    return url


def post(url: str, payload: dict, timeout: float, attempts: int = 3) -> int:
    """POST one JSON payload, retrying transient failures with backoff."""
    body = json.dumps(payload).encode("utf-8")
    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        request = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return int(response.status)
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code < 500 and exc.code != 429:
                raise
        except (urllib.error.URLError, TimeoutError) as exc:
            last_error = exc
        if attempt < attempts:
            time.sleep(min(2**attempt, 10))
    raise RuntimeError(f"webhook failed after {attempts} attempts: {last_error}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Forward NDJSON findings to a webhook (opt-in, outside Beacon Hunter).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--url", required=True, type=_validated_url, help="Webhook endpoint (http/https)"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Validate input and print, send nothing"
    )
    parser.add_argument(
        "--timeout", type=float, default=10.0, help="Per-request timeout in seconds"
    )
    args = parser.parse_args(argv)

    forwarded = 0
    for number, line in enumerate(sys.stdin, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            finding = json.loads(line)
        except json.JSONDecodeError as exc:
            print(f"line {number}: not valid JSON: {exc}", file=sys.stderr)
            return 1
        if not isinstance(finding, dict):
            print(f"line {number}: expected a JSON object", file=sys.stderr)
            return 1
        if args.dry_run:
            print(json.dumps(finding, sort_keys=True, ensure_ascii=False))
        else:
            post(args.url, {"source": "beacon-hunter", "finding": finding}, args.timeout)
        forwarded += 1

    verb = "validated" if args.dry_run else "forwarded"
    print(f"{forwarded} finding(s) {verb}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
