"""Rotation-aware incremental line tailing for ``analyze-stream``.

Reading a growing log file is deceptively tricky:

- a poll can land in the middle of a line, and the partial tail must be
  re-joined with the next chunk instead of being parsed (and silently dropped);
- log rotation/truncation must reset the read offset instead of replaying or
  skipping data;
- a file that never contains a newline must not grow memory without bound.

:class:`LineTailer` handles all three and returns only complete lines.
"""

from __future__ import annotations

from pathlib import Path
from typing import List

#: Cap for a single unterminated line; protects memory on pathological files.
MAX_PARTIAL_BYTES = 8 * 1024 * 1024


class LineTailer:
    """Read complete new lines from a file that may grow, truncate or rotate."""

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.offset = 0
        self.rotations = 0
        self.rotated = False
        self._buffer = ""

    def reset(self) -> None:
        self.offset = 0
        self._buffer = ""

    def read_new(self) -> List[str]:
        """Return lines appended since the previous call (complete lines only)."""
        self.rotated = False
        try:
            size = self.path.stat().st_size
        except OSError:
            return []
        if size < self.offset:
            # Truncated or replaced by a smaller file: start over.
            self.reset()
            self.rotations += 1
            self.rotated = True
        if size <= self.offset:
            return []
        try:
            with self.path.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(self.offset)
                chunk = fh.read()
                self.offset = fh.tell()
        except OSError:
            return []

        data = self._buffer + chunk
        parts = data.split("\n")
        # Everything after the last newline is an incomplete line for next time.
        self._buffer = parts.pop()
        if len(self._buffer) > MAX_PARTIAL_BYTES:
            self._buffer = self._buffer[-MAX_PARTIAL_BYTES:]
        return [line.rstrip("\r") for line in parts]
