from __future__ import annotations

import json

import pytest

from beacon_hunter import __version__
from beacon_hunter.cli import main


def test_version() -> None:
    assert __version__ == "0.11.0"


def test_help_runs() -> None:
    result = main(["--help"])
    assert result == 0


def test_analyze_basic(tmp_path) -> None:
    data = {
        "flows": [
            {
                "src": "10.0.0.1",
                "dst": "10.0.0.2",
                "timestamps": [1.0, 2.0, 3.0, 4.0],
                "sizes": [100, 100, 100, 100],
            }
        ]
    }
    p = tmp_path / "in.json"
    p.write_text(json.dumps(data))
    out = tmp_path / "out.json"
    result = main(["analyze", str(p), "--output", str(out)])
    assert result == 0
    assert out.exists()


def test_report_json(tmp_path) -> None:
    data = {"results": [{"score": 0.9}]}
    p = tmp_path / "r.json"
    p.write_text(json.dumps(data))
    result = main(["report", str(p), "--format", "json"])
    assert result == 0
