"""Operational behaviour: timezone, IPv6, empty input, filters, config-check."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from click.testing import CliRunner

from beacon_hunter.cli import main
from beacon_hunter.config import Config, resolve_timezone
from beacon_hunter.detection.signals import _is_business_hours
from beacon_hunter.ingest.base import Event, canonical_host


def _csv(path, n=20, step=60, dst="evil.example.com", extra=""):
    lines = ["timestamp,src_ip,dst,dst_port,proto,bytes_sent,bytes_received,user_agent"]
    base = datetime(2026, 1, 5, 9, 0, 0, tzinfo=timezone.utc)  # Monday
    for i in range(n):
        ts = base + timedelta(seconds=i * step)
        lines.append(f"{ts:%Y-%m-%dT%H:%M:%SZ},10.0.0.5,{dst},443,tcp,120,80,Mozilla/5.0{extra}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


# --- timezone ---------------------------------------------------------------


def test_resolve_timezone_offsets_and_invalid():
    assert resolve_timezone("+02:00").utcoffset(None) == timedelta(hours=2)
    assert resolve_timezone("-05:30").utcoffset(None) == timedelta(hours=-5, minutes=-30)
    assert resolve_timezone("UTC").utcoffset(None) == timedelta(0)
    assert resolve_timezone("Not/AZone").utcoffset(None) == timedelta(0)


def test_business_hours_are_evaluated_in_local_timezone():
    ts = datetime(2026, 1, 5, 7, 30, tzinfo=timezone.utc)  # 07:30 UTC = 09:30 +02:00
    assert _is_business_hours(ts, Config(timezone="UTC")) is False
    assert _is_business_hours(ts, Config(timezone="+02:00")) is True


def test_config_timezone_is_resolved():
    assert Config(timezone="+03:00").tz.utcoffset(None) == timedelta(hours=3)


# --- IPv6 canonicalization --------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("2001:DB8:0:0:0:0:0:1", "2001:db8::1"),
        ("[2001:db8::1]:443", "2001:db8::1"),
        ("EVIL.Example.COM", "evil.example.com"),
        (" 10.0.0.1 ", "10.0.0.1"),
        ("", ""),
    ],
)
def test_canonical_host(raw, expected):
    assert canonical_host(raw) == expected


def test_ipv6_variants_share_one_group(tmp_path):
    from beacon_hunter.ingest.base import normalize_events

    t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = [
        Event(ts=t, src_ip="2001:DB8::1", dst="2001:db8:0:0::2", dst_port=443),
        Event(
            ts=t + timedelta(seconds=60), src_ip="2001:db8:0:0::1", dst="2001:DB8::2", dst_port=443
        ),
    ]
    normalized = normalize_events(events)
    assert {e.src_ip for e in normalized} == {"2001:db8::1"}
    assert {e.dst for e in normalized} == {"2001:db8::2"}
    assert len({e.group_key for e in normalized}) == 1


# --- CLI --------------------------------------------------------------------


def test_empty_input_exits_3_unless_allowed(tmp_path):
    path = tmp_path / "empty.csv"
    path.write_text("timestamp,src_ip,dst\n", encoding="utf-8")
    runner = CliRunner()
    res = runner.invoke(main, ["analyze", str(path), "--format", "csv"])
    assert res.exit_code == 3, res.output
    ok = runner.invoke(main, ["analyze", str(path), "--format", "csv", "--allow-empty"])
    assert ok.exit_code == 0


def test_empty_dns_input_exits_3(tmp_path):
    path = tmp_path / "empty.csv"
    path.write_text("timestamp,src_ip,dst,dst_port\n", encoding="utf-8")
    runner = CliRunner()
    assert runner.invoke(main, ["analyze-dns", str(path), "--format", "csv"]).exit_code == 3
    assert (
        runner.invoke(
            main, ["analyze-dns", str(path), "--format", "csv", "--allow-empty"]
        ).exit_code
        == 0
    )


def _findings(path):
    with open(path, encoding="utf-8") as fh:
        return json.loads(fh.read())["findings"]


def test_since_until_filter_events(tmp_path):
    csv = _csv(tmp_path / "a.csv", n=20)
    runner = CliRunner()
    out_all = tmp_path / "all.json"
    out_win = tmp_path / "win.json"
    runner.invoke(
        main,
        ["analyze", csv, "-f", "json", "-o", str(out_all), "--min-score", "0", "--fail-on", "none"],
    )
    runner.invoke(
        main,
        [
            "analyze",
            csv,
            "-f",
            "json",
            "-o",
            str(out_win),
            "--min-score",
            "0",
            "--fail-on",
            "none",
            "--since",
            "2026-01-05T09:00:00Z",
            "--until",
            "2026-01-05T09:05:00Z",
        ],
    )
    all_f = _findings(str(out_all))[0]
    win_f = _findings(str(out_win))[0]
    assert all_f["sample_count"] == 20
    assert win_f["sample_count"] == 6


def test_dedupe_removes_duplicate_rows(tmp_path):
    path = tmp_path / "dup.csv"
    _csv(path, n=10)
    text = path.read_text(encoding="utf-8")
    path.write_text(
        text + "\n".join(text.splitlines()[1:]) + "\n", encoding="utf-8"
    )  # duplicate every row
    runner = CliRunner()
    out = tmp_path / "d.json"
    runner.invoke(
        main,
        [
            "analyze",
            str(path),
            "-f",
            "json",
            "-o",
            str(out),
            "--min-score",
            "0",
            "--fail-on",
            "none",
            "--dedupe",
        ],
    )
    assert _findings(str(out))[0]["sample_count"] == 10


def test_config_check_valid_and_unknown_key(tmp_path):
    runner = CliRunner()
    good = tmp_path / "good.yaml"
    good.write_text("min_score: 80\nmin_samples: 8\n", encoding="utf-8")
    res = runner.invoke(main, ["config-check", "--config", str(good)])
    assert res.exit_code == 0, res.output
    assert "Configuration is valid" in res.output

    bad = tmp_path / "bad.yaml"
    bad.write_text("min_scor: 80\n", encoding="utf-8")
    res_bad = runner.invoke(main, ["config-check", "--config", str(bad)])
    assert res_bad.exit_code == 1
    assert "unknown key" in res_bad.output.lower()


def test_config_check_flags_bad_values(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_text(
        "min_samples: 1\njitter_tolerance: 2\nstream_poll_seconds: 0\n", encoding="utf-8"
    )
    res = CliRunner().invoke(main, ["config-check", "--config", str(path)])
    assert res.exit_code == 1
    assert "min_samples" in res.output
    assert "stream_poll_seconds" in res.output


def test_config_check_accepts_positive_stream_poll_interval(tmp_path):
    path = tmp_path / "poll.yaml"
    path.write_text("stream_poll_seconds: 0.000001\n", encoding="utf-8")

    res = CliRunner().invoke(main, ["config-check", "--config", str(path)])

    assert res.exit_code == 0, res.output
    assert "Configuration is valid" in res.output


def test_config_check_rejects_huge_stream_poll_integer(tmp_path):
    path = tmp_path / "huge-poll.yaml"
    path.write_text(f"stream_poll_seconds: 1{'0' * 1000}\n", encoding="utf-8")

    res = CliRunner().invoke(main, ["config-check", "--config", str(path)])

    assert res.exit_code == 1
    assert "stream_poll_seconds" in res.output
    assert "Traceback" not in res.output


def test_sarif_has_stable_fingerprints(tmp_path):
    csv = _csv(tmp_path / "s.csv")
    runner = CliRunner()
    a = tmp_path / "a.sarif"
    b = tmp_path / "b.sarif"
    for target in (a, b):
        runner.invoke(
            main,
            [
                "analyze",
                csv,
                "-f",
                "sarif",
                "-o",
                str(target),
                "--min-score",
                "0",
                "--fail-on",
                "none",
            ],
        )
    fp_a = json.loads(a.read_text(encoding="utf-8"))["runs"][0]["results"][0]["partialFingerprints"]
    fp_b = json.loads(b.read_text(encoding="utf-8"))["runs"][0]["results"][0]["partialFingerprints"]
    assert fp_a == fp_b
    assert list(fp_a.values())[0]


# --- suppression ------------------------------------------------------------


def test_json_findings_carry_a_fingerprint(tmp_path):
    csv = _csv(tmp_path / "fp.csv")
    out = tmp_path / "fp.json"
    CliRunner().invoke(
        main,
        ["analyze", csv, "-f", "json", "-o", str(out), "--min-score", "0", "--fail-on", "none"],
    )
    fp = _findings(str(out))[0]["fingerprint"]
    assert len(fp) == 16 and int(fp, 16) >= 0


def test_ack_file_hides_findings_and_passes_gate(tmp_path):
    csv = _csv(tmp_path / "ack.csv")
    first = tmp_path / "first.json"
    runner = CliRunner()
    runner.invoke(
        main,
        ["analyze", csv, "-f", "json", "-o", str(first), "--min-score", "0", "--fail-on", "none"],
    )
    fp = _findings(str(first))[0]["fingerprint"]
    ack = tmp_path / "ack.json"
    ack.write_text(
        json.dumps({"suppressed": [{"fingerprint": fp, "reason": "known SaaS"}]}), encoding="utf-8"
    )

    out = tmp_path / "second.json"
    res = runner.invoke(
        main,
        ["analyze", csv, "-f", "json", "-o", str(out), "--ack-file", str(ack)],
    )
    assert res.exit_code == 0, res.output
    assert _findings(str(out)) == []
    assert "hidden by ack file" in res.output


def test_ack_file_accepts_plain_list_and_noise_map(tmp_path):
    from beacon_hunter.suppress import load_suppressions

    as_list = tmp_path / "list.json"
    as_list.write_text(json.dumps(["ABC1234567890DEF"]), encoding="utf-8")
    assert load_suppressions(str(as_list)) == {"abc1234567890def"}

    as_noise = tmp_path / "noise.json"
    as_noise.write_text(json.dumps({"noise": {"abc1234567890def": "ticketing"}}), encoding="utf-8")
    assert load_suppressions(str(as_noise)) == {"abc1234567890def"}


def test_bad_ack_file_is_a_clean_error(tmp_path):
    csv = _csv(tmp_path / "bad.csv")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    res = CliRunner().invoke(main, ["analyze", csv, "--ack-file", str(bad)])
    assert res.exit_code != 0
    assert "not valid JSON" in res.output
    assert "Traceback" not in res.output


# --- explain / ndjson -------------------------------------------------------


def _analyze_json(tmp_path, name="f.json"):
    csv = _csv(tmp_path / f"{name}.csv")
    out = tmp_path / name
    CliRunner().invoke(
        main,
        ["analyze", csv, "-f", "json", "-o", str(out), "--min-score", "0", "--fail-on", "none"],
    )
    return out


def test_explain_shows_contributions_and_counterfactual(tmp_path):
    findings = _analyze_json(tmp_path)
    res = CliRunner().invoke(main, ["explain", str(findings)])
    assert res.exit_code == 0, res.output
    text = " ".join(res.output.split())
    assert "score=" in text
    assert "Signal contributions" in text
    assert "fingerprint=" in text
    assert "Counterfactual" in text


def test_explain_unknown_id_fails_cleanly(tmp_path):
    findings = _analyze_json(tmp_path)
    res = CliRunner().invoke(main, ["explain", str(findings), "--id", "BH-9999"])
    assert res.exit_code != 0
    assert "not found" in res.output
    assert "Traceback" not in res.output


def test_ndjson_output_is_one_object_per_line(tmp_path):
    csv = _csv(tmp_path / "nd.csv")
    out = tmp_path / "findings.ndjson"
    res = CliRunner().invoke(
        main,
        ["analyze", csv, "-f", "ndjson", "-o", str(out), "--min-score", "0", "--fail-on", "none"],
    )
    assert res.exit_code == 0, res.output
    lines = [line for line in out.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["dst"] == "evil.example.com"
    assert record["fingerprint"]


def test_report_can_emit_ndjson(tmp_path):
    findings = _analyze_json(tmp_path, name="src.json")
    out = tmp_path / "rendered.ndjson"
    res = CliRunner().invoke(main, ["report", str(findings), "-f", "ndjson", "-o", str(out)])
    assert res.exit_code == 0, res.output
    assert json.loads(out.read_text(encoding="utf-8").splitlines()[0])["dst"] == "evil.example.com"


def test_exclude_regex_filters_findings(tmp_path):
    csv = _csv(tmp_path / "ex.csv")
    out = tmp_path / "ex.json"
    res = CliRunner().invoke(
        main,
        [
            "analyze",
            csv,
            "-f",
            "json",
            "-o",
            str(out),
            "--min-score",
            "0",
            "--fail-on",
            "none",
            "--exclude",
            r"^evil\.",
        ],
    )
    assert res.exit_code == 0, res.output
    assert _findings(str(out)) == []


def test_exclude_invalid_regex_is_clean_error(tmp_path):
    csv = _csv(tmp_path / "ex2.csv")
    res = CliRunner().invoke(main, ["analyze", csv, "--exclude", "["])
    assert res.exit_code != 0
    assert "invalid --exclude regex" in res.output
    assert "Traceback" not in res.output


# --- ack helper -------------------------------------------------------------


def test_ack_command_writes_usable_ack_file(tmp_path):
    findings = _analyze_json(tmp_path, name="acksrc.json")
    ack = tmp_path / "ack.json"
    res = CliRunner().invoke(main, ["ack", str(findings), "--reason", "known SaaS", "-o", str(ack)])
    assert res.exit_code == 0, res.output
    payload = json.loads(ack.read_text(encoding="utf-8"))
    entry = payload["suppressed"][0]
    assert entry["reason"] == "known SaaS"
    assert entry["dst"] == "evil.example.com"

    from beacon_hunter.suppress import load_suppressions

    assert load_suppressions(str(ack)) == {entry["fingerprint"]}

    hidden = tmp_path / "hidden.json"
    csv = tmp_path / "acksrc.json.csv"
    res = CliRunner().invoke(
        main,
        [
            "analyze",
            str(csv),
            "-f",
            "json",
            "-o",
            str(hidden),
            "--ack-file",
            str(ack),
            "--fail-on",
            "none",
        ],
    )
    assert res.exit_code == 0, res.output
    assert json.loads(hidden.read_text(encoding="utf-8"))["findings"] == []


def test_ack_command_merges_without_duplicates(tmp_path):
    findings = _analyze_json(tmp_path, name="merge.json")
    ack = tmp_path / "ack.json"
    runner = CliRunner()
    assert runner.invoke(main, ["ack", str(findings), "-o", str(ack)]).exit_code == 0
    second = runner.invoke(main, ["ack", str(findings), "-o", str(ack)])
    assert second.exit_code == 0
    assert "already acknowledged" in second.output
    assert len(json.loads(ack.read_text(encoding="utf-8"))["suppressed"]) == 1


def test_ack_command_rejects_unknown_id(tmp_path):
    findings = _analyze_json(tmp_path, name="noid.json")
    res = CliRunner().invoke(
        main, ["ack", str(findings), "--id", "BH-9999", "-o", str(tmp_path / "empty.json")]
    )
    assert res.exit_code == 1
    assert "nothing acknowledged" in res.output
