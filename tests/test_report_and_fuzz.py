"""Tests for `report`, `--ioc-file`, and fuzz-style parser robustness."""

import json
import random
from datetime import datetime, timedelta, timezone

from click.testing import CliRunner

from beacon_hunter.cli import main
from beacon_hunter.config import Config
from beacon_hunter.detection.periodicity import analyze_periodicity
from beacon_hunter.detection.scoring import Finding, score_finding
from beacon_hunter.detection.signals import compute_signals
from beacon_hunter.ingest.base import Event, parse_ts
from beacon_hunter.ingest.csv_ingest import parse_csv
from beacon_hunter.ingest.json_ingest import _event_from_obj, parse_json
from beacon_hunter.ingest.zeek_ingest import parse_zeek

ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]


def _finding():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = [
        Event(
            ts=base + timedelta(seconds=i * 60),
            src_ip="10.0.0.5",
            dst="evil-c2.example.com",
            dst_port=443,
            proto="tcp",
            bytes_sent=100,
            bytes_received=50,
        )
        for i in range(12)
    ]
    cfg = Config()
    p = analyze_periodicity(events, min_samples=5)
    sig = compute_signals(events, p, cfg, baseline=None)
    return score_finding(events, p, sig, cfg, finding_counter=0)


def test_finding_roundtrip_dict():
    f = _finding()
    d = f.to_dict()
    g = Finding.from_dict(d)
    assert g.dst == f.dst
    assert abs(g.score - f.score) < 0.05
    assert g.confidence == f.confidence
    assert g.sample_count == f.sample_count
    assert len(g.signals.signals) == len(f.signals.signals)


def test_report_command_rerenders_json(tmp_path):
    f = _finding()
    src = tmp_path / "f.json"
    src.write_text(
        json.dumps({"tool": "beacon-hunter", "findings": [f.to_dict()]}), encoding="utf-8"
    )
    out = tmp_path / "r.html"
    runner = CliRunner()
    res = runner.invoke(main, ["report", str(src), "-f", "html", "-o", str(out)])
    assert res.exit_code == 0, res.output
    html = out.read_text(encoding="utf-8")
    assert "evil-c2.example.com" in html


def test_report_command_rejects_non_findings(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    runner = CliRunner()
    res = runner.invoke(main, ["report", str(bad), "-f", "json", "-o", str(tmp_path / "o.json")])
    assert res.exit_code != 0


def test_ioc_file_sets_high_confidence(tmp_path):
    ioc = tmp_path / "iocs.txt"
    ioc.write_text("# comment line\nevil-c2.example.com\n", encoding="utf-8")
    out = tmp_path / "o.json"
    runner = CliRunner()
    res = runner.invoke(
        main,
        [
            "analyze",
            str(ROOT / "examples/sample_telemetry.csv"),
            "--min-score",
            "60",
            "--ioc-file",
            str(ioc),
            "-f",
            "json",
            "-o",
            str(out),
        ],
    )
    assert res.exit_code in (0, 1)
    data = json.loads(out.read_text(encoding="utf-8"))
    evil = [x for x in data["findings"] if x["dst"] == "evil-c2.example.com"]
    assert evil and evil[0]["confidence"] == "high"


def test_fuzz_json_event_from_random_dicts():
    rng = random.Random(1234)
    keys = [
        "timestamp",
        "time",
        "ts",
        "src_ip",
        "dst",
        "dst_port",
        "bytes_sent",
        "user_agent",
        "proto",
    ]
    for _ in range(300):
        obj = {}
        for k in rng.sample(keys, rng.randint(0, len(keys))):
            choice = rng.randint(0, 4)
            if choice == 0:
                obj[k] = rng.randint(-(10**9), 10**12)
            elif choice == 1:
                obj[k] = rng.random() * 1e18
            elif choice == 2:
                obj[k] = "".join(chr(rng.randint(1, 0x2FFF)) for _ in range(rng.randint(0, 20)))
            elif choice == 3:
                obj[k] = rng.choice([None, "-", "", "nan", "inf", True])
            else:
                obj[k] = [rng.randint(0, 9) for _ in range(3)]
        e = _event_from_obj(obj)  # must not raise
        assert isinstance(e, Event)


def test_fuzz_parse_ts_random():
    rng = random.Random(99)
    for _ in range(500):
        if rng.random() < 0.5:
            v = rng.uniform(-1e15, 1e15)
        else:
            v = "".join(chr(rng.randint(0, 0x2FFF)) for _ in range(rng.randint(0, 15)))
        parse_ts(v)  # must not raise


def test_fuzz_parsers_random_bytes(tmp_path):
    rng = random.Random(7)
    for i in range(20):
        blob = bytes(rng.randint(0, 255) for _ in range(rng.randint(0, 400)))
        p = tmp_path / f"f{i}.dat"
        p.write_bytes(blob)
        assert isinstance(parse_csv(str(p)), list)
        assert isinstance(parse_json(str(p)), list)
        assert isinstance(parse_zeek(str(p)), list)


def test_selftest_all_pass():
    from beacon_hunter.selftest import run_selftest

    results = run_selftest()
    assert len(results) >= 6
    assert all(r["ok"] for r in results), [r for r in results if not r["ok"]]


def test_selftest_command_exit_zero():
    runner = CliRunner()
    res = runner.invoke(main, ["selftest"])
    assert res.exit_code == 0, res.output


def test_top_limits_table_rows():
    runner = CliRunner()
    res = runner.invoke(
        main,
        [
            "analyze",
            str(ROOT / "examples/sample_telemetry.csv"),
            str(ROOT / "examples/sample_jitter.csv"),
            "--min-score",
            "50",
            "--top",
            "1",
        ],
    )
    assert res.exit_code in (0, 1)
    # one table row plus at most one detail heading
    assert res.output.count("BH-") <= 2


def test_json_summary_block(tmp_path):
    from beacon_hunter.reporting.json_report import write_json

    f = _finding()
    out = tmp_path / "r.json"
    write_json([f], str(out), 0)
    data = json.loads(out.read_text(encoding="utf-8"))
    assert "summary" in data
    assert sum(data["summary"]["by_confidence"].values()) == 1
    assert data["summary"]["top_hosts"][0]["src_ip"] == "10.0.0.5"
    assert data["summary"]["top_hosts"][0]["max_score"] > 0


def test_allowlist_and_ioc_cidr_matching():
    from beacon_hunter.config import Config

    cfg = Config(allowlist=["10.0.0.0/8", "*.corp.example"], ioc_ips=["203.0.113.0/24"])
    assert cfg.is_allowlisted("10.4.5.6") is True
    assert cfg.is_allowlisted("11.0.0.1") is False
    assert cfg.is_allowlisted("host.corp.example") is True
    assert cfg.is_allowlisted("10.0.0.1/8") is False  # not an IP value
    assert cfg.is_ioc("203.0.113.9") is True
    assert cfg.is_ioc("203.0.114.9") is False
    # Malformed CIDR entries must never raise.
    bad = Config(allowlist=["10.0.0.0/99", "not-a/cidr"])
    assert bad.is_allowlisted("10.0.0.1") is False


def test_dns_json_is_sanitized_and_finite(tmp_path):
    import math as _math

    from beacon_hunter.detection.dns_beacon import DnsFinding
    from beacon_hunter.detection.periodicity import PeriodicityResult
    from beacon_hunter.reporting.dns_report import write_dns_json

    f = DnsFinding(
        src_ip="10.0.0.5\x1b[31m",
        base_domain="evil.example\x00\r\n",
        query_count=12,
        unique_subdomains=9,
        avg_subdomain_len=float("nan"),
        max_entropy=float("inf"),
        periodicity=PeriodicityResult(
            sample_count=12,
            mean_interval=float("nan"),
            std_interval=1.0,
            cv=float("inf"),
            dominant_period=60.0,
            jitter_ratio=0.1,
            is_periodic=True,
            is_jittered=False,
        ),
        score=88.0,
        grade="B",
        confidence="high",
        signals=[{"name": "periodic_dns", "score": float("nan"), "evidence": "CV=\x1b[2J0.1"}],
    )
    out = tmp_path / "dns.json"
    write_dns_json([f], str(out))
    raw = out.read_text(encoding="utf-8")
    # Strict JSON: no NaN/Infinity tokens.
    assert "NaN" not in raw and "Infinity" not in raw
    data = json.loads(raw)
    rec = data["findings"][0]
    assert "\x1b" not in rec["src_ip"] and "\x1b" not in rec["base_domain"]
    assert "\x1b" not in rec["signals"][0]["evidence"]
    assert _math.isfinite(rec["max_entropy"]) and _math.isfinite(rec["periodicity"]["cv"])
    assert rec["base_domain"] == "evil.example"
    assert data["summary"]["by_confidence"]["high"] == 1
    assert data["summary"]["top_domains"][0]["base_domain"] == "evil.example"
