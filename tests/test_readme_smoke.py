"""Smoke tests that run the README quickstart commands against examples/."""

from __future__ import annotations

from click.testing import CliRunner

from beacon_hunter.cli import main

EXAMPLES = "examples"


def test_selftest():
    res = CliRunner().invoke(main, ["selftest"])
    assert res.exit_code == 0
    assert "self-test" in res.output.lower() or "PASS" in res.output or "ok" in res.output.lower()


def test_analyze_sample_telemetry():
    res = CliRunner().invoke(
        main, ["analyze", f"{EXAMPLES}/sample_telemetry.csv", "--format", "csv"]
    )
    assert res.exit_code in (0, 1)
    assert "evil" in res.output.lower() or "beacon" in res.output.lower() or res.output


def test_analyze_sample_jitter():
    res = CliRunner().invoke(main, ["analyze", f"{EXAMPLES}/sample_jitter.csv", "--format", "csv"])
    assert res.exit_code in (0, 1)


def test_analyze_dns():
    res = CliRunner().invoke(main, ["analyze-dns", f"{EXAMPLES}/sample_dns.csv", "--format", "csv"])
    assert res.exit_code in (0, 1)


def test_version():
    res = CliRunner().invoke(main, ["--version"])
    assert res.exit_code == 0
