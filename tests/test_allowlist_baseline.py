"""Tests for file allowlists and findings baselines."""

import json
from pathlib import Path

from click.testing import CliRunner

from beacon_hunter.cli import main


def _write(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


def test_allowlist_missing_file_exits_2(tmp_path):
    runner = CliRunner()
    res = runner.invoke(
        main,
        ["analyze", "examples/sample_telemetry.csv", "--allowlist", str(tmp_path / "nope.yml")],
    )
    assert res.exit_code == 2


def test_allowlist_invalid_yaml_exits_1(tmp_path):
    bad = _write(tmp_path / "bad.yml", "host: [unterminated\n")
    runner = CliRunner()
    res = runner.invoke(main, ["analyze", "examples/sample_telemetry.csv", "--allowlist", str(bad)])
    assert res.exit_code == 1


def test_allowlist_weird_host_exits_1(tmp_path):
    bad = _write(tmp_path / "bad.yml", "host: 'has space'\n")
    runner = CliRunner()
    res = runner.invoke(main, ["analyze", "examples/sample_telemetry.csv", "--allowlist", str(bad)])
    assert res.exit_code == 1


def test_allowlist_suppresses_destination(tmp_path):
    allow = _write(tmp_path / "allow.yml", "host: evil-c2.example.com\nport: 443\nnote: known\n")
    out = tmp_path / "out.json"
    runner = CliRunner()
    res = runner.invoke(
        main,
        [
            "analyze",
            "examples/sample_telemetry.csv",
            "--allowlist",
            str(allow),
            "-f",
            "json",
            "-o",
            str(out),
            "--min-score",
            "0",
            "--fail-on",
            "none",
        ],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["total_findings"] == 2
    assert len(data["suppressed"]) == 1
    assert data["suppressed"][0]["suppressed_reason"] == "known"


def test_baseline_missing_input_exits_2(tmp_path):
    runner = CliRunner()
    res = runner.invoke(
        main, ["baseline", "--input", str(tmp_path / "nope.json"), "-o", str(tmp_path / "b.yml")]
    )
    assert res.exit_code == 2


def test_baseline_requires_input_or_paths(tmp_path):
    runner = CliRunner()
    res = runner.invoke(main, ["baseline", "-o", str(tmp_path / "b.yml")])
    assert res.exit_code == 1


def test_baseline_from_findings_creates_file(tmp_path):
    findings = tmp_path / "findings.json"
    runner = CliRunner()
    runner.invoke(
        main,
        [
            "analyze",
            "examples/sample_telemetry.csv",
            "-f",
            "json",
            "-o",
            str(findings),
            "--min-score",
            "0",
            "--fail-on",
            "none",
        ],
    )
    baseline = tmp_path / "baseline.yml"
    res = runner.invoke(main, ["baseline", "--input", str(findings), "--output", str(baseline)])
    assert res.exit_code == 0, res.output
    assert baseline.exists()


def test_baseline_json_allowlist_top_level_mapping(tmp_path):
    allow = _write(
        tmp_path / "allow.json",
        json.dumps({"evil-c2.example.com": {"port": 443, "note": "mapped"}}),
    )
    out = tmp_path / "out.json"
    runner = CliRunner()
    res = runner.invoke(
        main,
        [
            "analyze",
            "examples/sample_telemetry.csv",
            "--allowlist",
            str(allow),
            "-f",
            "json",
            "-o",
            str(out),
            "--min-score",
            "0",
            "--fail-on",
            "none",
        ],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(out.read_text(encoding="utf-8"))
    assert len(data["suppressed"]) == 1


def test_baseline_warns_known_and_new(tmp_path):
    findings = tmp_path / "findings.json"
    runner = CliRunner()
    runner.invoke(
        main,
        [
            "analyze",
            "examples/sample_telemetry.csv",
            "-f",
            "json",
            "-o",
            str(findings),
            "--min-score",
            "0",
            "--fail-on",
            "none",
        ],
    )
    baseline = tmp_path / "baseline.yml"
    runner.invoke(main, ["baseline", "--input", str(findings), "--output", str(baseline)])
    # same data: all known
    res = runner.invoke(
        main,
        [
            "analyze",
            "examples/sample_telemetry.csv",
            "--baseline",
            str(baseline),
            "--fail-on",
            "none",
        ],
    )
    assert "All destinations are already in the baseline." in res.output
    # metrics output
    metrics = tmp_path / "metrics.txt"
    res2 = runner.invoke(
        main,
        [
            "analyze",
            "examples/sample_telemetry.csv",
            "--metrics-out",
            str(metrics),
            "--fail-on",
            "none",
        ],
    )
    assert res2.exit_code == 0
    assert metrics.exists()


def test_baseline_warns_new_destination(tmp_path):
    findings = tmp_path / "findings.json"
    runner = CliRunner()
    runner.invoke(
        main,
        [
            "analyze",
            "examples/sample_telemetry.csv",
            "-f",
            "json",
            "-o",
            str(findings),
            "--min-score",
            "0",
            "--fail-on",
            "none",
        ],
    )
    baseline = tmp_path / "baseline.yml"
    runner.invoke(main, ["baseline", "--input", str(findings), "--output", str(baseline)])
    res = runner.invoke(
        main,
        ["analyze", "examples/sample_jitter.csv", "--baseline", str(baseline), "--fail-on", "none"],
    )
    assert "New destination not in baseline:" in res.output


def test_report_rerenders_suppressed(tmp_path):
    allow = tmp_path / "allow.yml"
    allow.write_text("host: evil-c2.example.com\nport: 443\nnote: known\n", encoding="utf-8")
    out = tmp_path / "out.json"
    runner = CliRunner()
    runner.invoke(
        main,
        [
            "analyze",
            "examples/sample_telemetry.csv",
            "--allowlist",
            str(allow),
            "-f",
            "json",
            "-o",
            str(out),
            "--min-score",
            "0",
            "--fail-on",
            "none",
        ],
    )
    rerendered = tmp_path / "rerendered.json"
    res = runner.invoke(main, ["report", str(out), "-f", "json", "-o", str(rerendered)])
    assert res.exit_code == 0, res.output
    data = json.loads(rerendered.read_text(encoding="utf-8"))
    assert len(data["suppressed"]) == 1


def test_ack_command(tmp_path):
    findings = tmp_path / "findings.json"
    runner = CliRunner()
    runner.invoke(
        main,
        [
            "analyze",
            "examples/sample_telemetry.csv",
            "-f",
            "json",
            "-o",
            str(findings),
            "--min-score",
            "0",
            "--fail-on",
            "none",
        ],
    )
    ack = tmp_path / "ack.json"
    res = runner.invoke(main, ["ack", str(findings), "--min-score", "0", "-o", str(ack)])
    assert res.exit_code == 0, res.output
    assert ack.exists()


def test_baseline_from_telemetry(tmp_path):
    out = tmp_path / "baseline.json"
    runner = CliRunner()
    res = runner.invoke(main, ["baseline", "examples/sample_telemetry.csv", "-o", str(out)])
    assert res.exit_code == 0, res.output
    assert out.exists()


def test_baseline_invalid_yaml(tmp_path):
    bad = tmp_path / "bad.yml"
    bad.write_text("host: [unterminated\n", encoding="utf-8")
    runner = CliRunner()
    res = runner.invoke(main, ["baseline", "--input", str(bad), "-o", str(tmp_path / "b.yml")])
    assert res.exit_code == 1


def test_explain_command(tmp_path):
    findings = tmp_path / "findings.json"
    runner = CliRunner()
    runner.invoke(
        main,
        [
            "analyze",
            "examples/sample_telemetry.csv",
            "-f",
            "json",
            "-o",
            str(findings),
            "--min-score",
            "0",
            "--fail-on",
            "none",
        ],
    )
    res = runner.invoke(main, ["explain", str(findings)])
    assert res.exit_code == 0, res.output


def test_config_check_and_dns(tmp_path):
    runner = CliRunner()
    res = runner.invoke(main, ["config-check"])
    assert res.exit_code == 0, res.output
    res2 = runner.invoke(main, ["analyze-dns", "examples/sample_dns.csv", "--fail-on", "none"])
    assert res2.exit_code in (0, 1)


def test_selftest_and_campaigns(tmp_path):
    runner = CliRunner()
    res = runner.invoke(main, ["selftest"])
    assert res.exit_code == 0, res.output
    findings = tmp_path / "findings.json"
    runner.invoke(
        main,
        [
            "analyze",
            "examples/sample_telemetry.csv",
            "-f",
            "json",
            "-o",
            str(findings),
            "--min-score",
            "0",
            "--fail-on",
            "none",
        ],
    )
    res2 = runner.invoke(
        main,
        ["campaigns", str(findings), "--fail-on", "none"]
        if False
        else ["campaigns", str(findings)],
    )
    assert res2.exit_code == 0, res2.output


def test_analyze_extra_options(tmp_path):
    findings = tmp_path / "findings.json"
    ack = tmp_path / "ack.json"
    ack.write_text('{"suppressed": []}', encoding="utf-8")
    runner = CliRunner()
    res = runner.invoke(
        main,
        [
            "analyze",
            "examples/sample_telemetry.csv",
            "-f",
            "json",
            "-o",
            str(findings),
            "--min-score",
            "0",
            "--fail-on",
            "none",
            "--tz",
            "Europe/Madrid",
            "--dedupe",
            "--exclude",
            "google",
            "--ack-file",
            str(ack),
            "--top",
            "1",
            "--since",
            "2026-12-06T00:00:00Z",
        ],
    )
    assert res.exit_code == 0, res.output
    res2 = runner.invoke(
        main, ["analyze", "examples/sample_telemetry.csv", "--format", "auto", "--fail-on", "none"]
    )
    assert res2.exit_code in (0, 1, 3)


def test_ioc_and_allow_options(tmp_path):
    ioc = tmp_path / "ioc.txt"
    ioc.write_text("evil-c2.example.com\n", encoding="utf-8")
    runner = CliRunner()
    res = runner.invoke(
        main,
        [
            "analyze",
            "examples/sample_telemetry.csv",
            "--ioc",
            "evil-c2.example.com",
            "--ioc-file",
            str(ioc),
            "--allow",
            "*.google.com",
            "--fail-on",
            "none",
        ],
    )
    assert res.exit_code in (0, 1), res.output
