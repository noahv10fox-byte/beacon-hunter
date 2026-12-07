"""Tests for the incremental line tailer used by analyze-stream."""

from __future__ import annotations

from beacon_hunter.stream import MAX_PARTIAL_BYTES, LineTailer


def test_partial_line_is_buffered_until_complete(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text('{"a": 1}\n{"b": ', encoding="utf-8")

    tailer = LineTailer(str(path))
    assert tailer.read_new() == ['{"a": 1}']

    with path.open("a", encoding="utf-8") as fh:
        fh.write('2}\n')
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
