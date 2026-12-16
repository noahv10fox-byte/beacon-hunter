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
from typing import List, Optional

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
        self._identity: Optional[tuple[int, int]] = None
        self._prefix = b""
        self._prefix_len = 256

    def reset(self) -> None:
        self.offset = 0
        self._buffer = ""
        self._identity = None
        self._prefix = b""
        self._prefix_len = 256

    def read_new(self) -> List[str]:
        """Return lines appended since the previous call (complete lines only)."""
        self.rotated = False
        try:
            st = self.path.stat()
        except OSError:
            return []
        size = st.st_size
        identity = (getattr(st, "st_dev", 0), getattr(st, "st_ino", 0))

        # Detect rotation/replacement/truncation.
        rotated = False
        if self._identity is not None and identity != self._identity or size < self.offset:
            rotated = True
        elif self.offset > 0:
            # Same inode and size big enough: verify the file still begins with
            # the prefix we recorded, otherwise it was replaced in place.
            try:
                with self.path.open("rb") as fh:
                    current_prefix = fh.read(min(self._prefix_len, size))
            except OSError:
                current_prefix = b""
            if (
                self._prefix
                and current_prefix[: len(self._prefix)] != self._prefix[: len(current_prefix)]
            ):
                rotated = True

        if rotated:
            self.reset()
            self.rotations += 1
            self.rotated = True

        if size <= self.offset:
            # Record prefix for future checks even when nothing new.
            self._record_prefix(size)
            return []

        try:
            with self.path.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(self.offset)
                chunk = fh.read()
                self.offset = fh.tell()
        except OSError:
            return []

        # Record prefix for future rotation detection.
        self._record_prefix(size)

        self._identity = identity
        data = self._buffer + chunk
        parts = data.split("\n")
        self._buffer = parts.pop()
        if len(self._buffer) > MAX_PARTIAL_BYTES:
            self._buffer = self._buffer[-MAX_PARTIAL_BYTES:]
        return [line.rstrip("\r") for line in parts]

    def _record_prefix(self, size: int) -> None:
        n = min(self._prefix_len, size)
        if n <= 0:
            self._prefix = b""
            return
        try:
            with self.path.open("rb") as fh:
                self._prefix = fh.read(n)
        except OSError:
            self._prefix = b""
