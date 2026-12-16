"""CLI error cases: clear messages, documented exit codes, no tracebacks."""

from __future__ import annotations

from click.testing import CliRunner

from beacon_hunter.cli import main


def test_missing_file_returns_usage():
    res = CliRunner().invoke(main, ["analyze", "does_not_exist.csv", "--format", "csv"])
    assert res.exit_code == 2
    assert "does not exist" in res.output.lower() or "error" in res.output.lower()


def test_unknown_argument_returns_usage():
    res = CliRunner().invoke(main, ["analyze", "examples/sample_telemetry.csv", "--bogus-flag"])
    assert res.exit_code == 2
    assert "no such option" in res.output.lower() or "error" in res.output.lower()


def test_invalid_format_returns_usage():
    res = CliRunner().invoke(
        main, ["analyze", "examples/sample_telemetry.csv", "--format", "frobnicate"]
    )
    assert res.exit_code == 2
    assert "invalid" in res.output.lower() or "error" in res.output.lower()


def test_no_command_prints_help():
    res = CliRunner().invoke(main, [])
    assert res.exit_code in (0, 2)
    assert "usage" in res.output.lower() or "commands" in res.output.lower()
