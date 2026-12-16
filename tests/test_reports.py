from __future__ import annotations

import json

import pytest

from beacon_hunter import __version__
from beacon_hunter.cli import main


def test_version() -> None:
    assert __version__ == "0.12.0"


def test_help_runs() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0


def test_analyze_basic(tmp_path) -> None:
    base = 1700000000
    data = {
        "events": [
            {
                "ts": base + 60 * i,
                "src_ip": "10.0.0.1",
                "dst": "c2.example",
                "dst_port": 443,
                "proto": "tcp",
                "bytes_sent": 120,
                "bytes_received": 80,
            }
            for i in range(40)
        ]
    }
    p = tmp_path / "in.json"
    p.write_text(json.dumps(data))
    out = tmp_path / "out.json"
    with pytest.raises(SystemExit) as exc:
        main(
            [
                "analyze",
                str(p),
                "--output",
                str(out),
                "--output-format",
                "json",
                "--min-score",
                "100",
            ]
        )
    assert exc.value.code == 0
    assert out.exists()


def test_report_json(tmp_path) -> None:
    data = {"findings": []}
    p = tmp_path / "r.json"
    p.write_text(json.dumps(data))
    with pytest.raises(SystemExit) as exc:
        main(["report", str(p), "--format", "json"])
    assert exc.value.code == 0
