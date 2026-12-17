"""File-opening helpers shared by the ingest parsers."""

from __future__ import annotations

import gzip
from typing import TextIO


def is_gzip(path: str) -> bool:
    """Return True when *path* points to a gzip stream.

    Detection uses both the file extension and the gzip magic bytes, so a
    gzipped capture saved without a ``.gz`` suffix is still recognised.
    """
    path_str = str(path)
    if path_str.lower().endswith(".gz"):
        return True
    try:
        with open(path_str, "rb") as fh:
            return fh.read(2) == b"\x1f\x8b"
    except OSError:
        return False


def open_text(path: str, newline: str | None = None) -> TextIO:
    """Open a text file for reading, transparently decompressing gzip streams."""
    if is_gzip(path):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace", newline=newline)
    return open(path, encoding="utf-8", errors="replace", newline=newline)
