"""Tests for the incremental line tailer used by analyze-stream."""

from __future__ import annotations

from click.testing import CliRunner

from beacon_hunter import cli
from beacon_hunter.cli import main
from beacon_hunter.stream import MAX_PARTIAL_BYTES, LineTailer


def test_partial_line_is_buffered_until_complete(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text('{"a": 1}\n{"b": ', encoding="utf-8")

    tailer = LineTailer(str(path))
    assert tailer.read_new() == ['{"a": 1}']

    with path.open("a", encoding="utf-8") as fh:
        fh.write("2}\n")
    assert tailer.read_new() == ['{"b": 2}']


def test_no_new_data_returns_empty(tmp_path):
    path = tmp_path / "log"
    path.write_text("one\ntwo\n", encoding="utf-8")
    tailer = LineTailer(str(path))
    assert tailer.read_new() == ["one", "two"]
    assert tailer.read_new() == []


def test_rotation_resets_offset_and_flags_rotation(tmp_path):
    path = tmp_path / "log"
    path.write_text("a\nb\nc\n", encoding="utf-8")
    tailer = LineTailer(str(path))
    assert tailer.read_new() == ["a", "b", "c"]

    path.write_text("x\n", encoding="utf-8")  # truncated/replaced
    assert tailer.read_new() == ["x"]
    assert tailer.rotated is True
    assert tailer.rotations == 1
    assert tailer.read_new() == []


def test_crlf_and_missing_file(tmp_path):
    path = tmp_path / "log"
    path.write_text("one\r\ntwo\r\n", encoding="utf-8")
    # Windows newline translation can leave blank entries; callers skip them.
    assert [ln for ln in LineTailer(str(path)).read_new() if ln] == ["one", "two"]
    assert LineTailer(str(tmp_path / "missing.log")).read_new() == []


def test_unterminated_line_is_bounded(tmp_path):
    path = tmp_path / "log"
    path.write_text("x" * (MAX_PARTIAL_BYTES + 1024), encoding="utf-8")
    tailer = LineTailer(str(path))
    assert tailer.read_new() == []
    assert len(tailer._buffer) <= MAX_PARTIAL_BYTES


def test_analyze_stream_rejects_nonpositive_poll_option(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text("", encoding="utf-8")

    result = CliRunner().invoke(main, ["analyze-stream", str(path), "--poll", "0"])

    assert result.exit_code == 2
    assert "must be finite and greater than zero" in result.output


def test_analyze_stream_accepts_small_positive_poll_option(tmp_path, monkeypatch):
    path = tmp_path / "events.jsonl"
    path.write_text("", encoding="utf-8")

    def stop_stream(_interval):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli.time, "sleep", stop_stream)

    result = CliRunner().invoke(main, ["analyze-stream", str(path), "--poll", "0.000001"])

    assert result.exit_code == 0, result.output
    assert "Stream stopped" in result.output


def test_analyze_stream_rejects_nonfinite_poll_option(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text("", encoding="utf-8")

    result = CliRunner().invoke(main, ["analyze-stream", str(path), "--poll", "nan"])

    assert result.exit_code == 2
    assert "must be finite and greater than zero" in result.output


def test_analyze_stream_rejects_nonpositive_poll_from_config(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text("", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text("stream_poll_seconds: -1\n", encoding="utf-8")

    result = CliRunner().invoke(main, ["analyze-stream", str(path), "--config", str(config)])

    assert result.exit_code == 1
    assert "stream_poll_seconds must be finite and greater than zero" in result.output
