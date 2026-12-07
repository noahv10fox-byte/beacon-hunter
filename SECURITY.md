# Security Policy

## Authorized use only

Beacon Hunter is a **defensive** detection tool. It analyzes telemetry you are
authorized to access. It does not capture traffic, execute code on remote hosts,
or attempt to access systems without permission. Do not use it to monitor
individuals without a lawful basis and explicit authorization.

## Data handling

- Beacon Hunter reads log files you point it at and writes reports to paths you
  choose. It makes no network connections.
- Findings may contain internal IP addresses and hostnames. Treat reports as
  sensitive operational data and store/transmit them accordingly.
- All report outputs sanitize untrusted fields: control/ANSI/bidi characters are
  stripped, field length is capped, and each format escapes for its context
  (HTML-escape, Markdown/HTML neutralization, Rich markup escape). HTML reports
  also ship a restrictive Content-Security-Policy (`default-src 'none'`).
- It does not execute telemetry content, and telemetry is never trusted for
  business logic: findings are heuristic. The only network-capable code in the
  repository is the separate, opt-in `scripts/forward_ndjson.py` example.
- Do not treat generated reports as trusted input to another system without
  validation.

## Threat model (what this tool defends against)

- Periodic command-and-control beaconing with fixed or jittered intervals.
- DNS tunneling / DGA-style resolution patterns.
- Low-and-slow communication that hides in business hours.

## Reporting a vulnerability

If you find a security issue in Beacon Hunter itself (e.g., a parsing crash that
leaks data, an injection in a report, or a scoring bypass), please open a private
security advisory on GitHub or email the maintainer. Do not open a public issue
for exploitable problems.

Please include:

- A description of the issue and its impact.
- Steps to reproduce (a minimal input file if relevant).
- Affected version.

## Supported versions

The latest minor release receives security fixes. This is an alpha/beta project;
pin a version if you depend on it in automation.
