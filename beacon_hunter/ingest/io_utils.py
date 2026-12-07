"""File-opening helpers shared by the ingest parsers."""

from __future__ import annotations

import gzip
from typing import Optional, TextIO


def is_gzip(path: str) -> bool:
    return str(path).lower().endswith(".gz")


def open_text(path: str, newline: Optional[str] = None) -> TextIO:
    """Open a text file for reading, transparently decompressing `.gz` files."""
    if is_gzip(path):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace", newline=newline)
    return open(path, "r", encoding="utf-8", errors="replace", newline=newline)
