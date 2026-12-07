"""Campaign correlation: grouping keys, thresholds and CLI output."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from click.testing import CliRunner

from beacon_hunter.campaigns import build_campaigns, destination_key
from beacon_hunter.cli import main
from beacon_hunter.detection.scoring import Finding


def _csv(path, hosts, dsts, n=18, step=60):
    lines = ["timestamp,src_ip,dst,dst_port,proto,bytes_sent,bytes_received,user_agent"]
    base = datetime(2026, 1, 5, 9, 0, tzinfo=timezone.utc)
    for host in hosts:
        for dst in dsts:
            for i in range(n):
                ts = base + timedelta(seconds=i * step)
                lines.append(f"{ts:%Y-%m-%dT%H:%M:%SZ},{host},{dst},443,tcp,120,80,Mozilla/5.0")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def _analyze(tmp_path, name, hosts, dsts):
    csv = _csv(tmp_path / f"{name}.csv", hosts, dsts)
    out = tmp_path / f"{name}.json"
    res = CliRunner().invoke(
        main,
        ["analyze", csv, "-f", "json", "-o", str(out), "--min-score", "0", "--fail-on", "none"],
    )
    assert res.exit_code == 0, res.output
    return out


def _findings(path):
    return [Finding.from_dict(d) for d in json.loads(path.read_text(encoding="utf-8"))["findings"]]


@pytest.mark.parametrize(
    "dst,relax,expected",
    [
        ("EVIL.Example.COM", False, "evil.example.com"),
        ("*.bad.example", False, "bad.example"),
        ("198.51.100.10", False, "198.51.100.10"),
        ("198.51.100.10", True, "198.51.100.0/24"),
        ("2001:db8::1", True, "2001:db8::/64"),
        ("a.b.evil.example.com", True, "example.com"),
        ("", False, "(unknown)"),
    ],
)
def test_destination_key(dst, relax, expected):
    assert destination_key(dst, relax) == expected


def test_campaign_needs_several_distinct_hosts(tmp_path):
    findings = _findings(_analyze(tmp_path, "two", ["10.0.0.5", "10.0.0.6"], ["evil.example.com"]))
    assert len(build_campaigns(findings, min_hosts=2)) == 1
    assert build_campaigns(findings, min_hosts=3) == []


def test_single_host_findings_are_not_a_campaign(tmp_path):
    findings = _findings(_analyze(tmp_path, "one", ["10.0.0.5"], ["evil.example.com"]))
    assert build_campaigns(findings) == []


def test_relax_groups_addresses_into_one_range(tmp_path):
    out = _analyze(tmp_path, "range", ["10.0.0.5", "10.0.0.6"], ["198.51.100.10", "198.51.100.11"])
    findings = _findings(out)
    assert len(findings) == 4
    relaxed = build_campaigns(findings, relax=True)
    assert [c.key for c in relaxed] == ["198.51.100.0/24"]
    assert len(relaxed[0].hosts) == 2
    assert len(build_campaigns(findings, relax=False)) == 2


def test_campaigns_command_emits_json(tmp_path):
    findings = _analyze(tmp_path, "cli", ["10.0.0.5", "10.0.0.6"], ["evil.example.com"])
    target = tmp_path / "campaigns.json"
    res = CliRunner().invoke(main, ["campaigns", str(findings), "-f", "json", "-o", str(target)])
    assert res.exit_code == 0, res.output
    payload = json.loads(target.read_text(encoding="utf-8"))
    campaign = payload["campaigns"][0]
    assert campaign["destination"] == "evil.example.com"
    assert campaign["host_count"] == 2
    assert campaign["interval_seconds"] == 60
    assert len(campaign["fingerprints"]) == 2
    assert campaign["mitre"]


def test_campaigns_command_table_and_markdown(tmp_path):
    findings = _analyze(tmp_path, "table", ["10.0.0.5", "10.0.0.6"], ["evil.example.com"])
    res = CliRunner().invoke(main, ["campaigns", str(findings)])
    assert res.exit_code == 0, res.output
    assert "evil.example.com" in " ".join(res.output.split())

    md = tmp_path / "campaigns.md"
    res = CliRunner().invoke(main, ["campaigns", str(findings), "-f", "markdown", "-o", str(md)])
    assert res.exit_code == 0, res.output
    text = md.read_text(encoding="utf-8")
    assert "| Destination | Hosts |" in text
    assert "evil.example.com" in text

    none = CliRunner().invoke(main, ["campaigns", str(findings), "--min-hosts", "3"])
    assert none.exit_code == 0
    assert "No destination" in none.output
