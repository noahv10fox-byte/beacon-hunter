"""Sanitization helpers for untrusted telemetry rendered into reports.

All fields that originate from log files (destination, host, user-agent,
evidence strings, ...) are attacker-controllable. When rendered to a terminal,
HTML file, or Markdown document they can:

- inject ANSI/OSC control sequences into a terminal (CWE-150 / terminal escape
  injection), e.g. clipboard writes or title changes;
- break HTML/Markdown structure or inject script/markup (CWE-79 / content
  injection);
- bloat reports with gigantic fields (resource exhaustion).

`clean` strips control/escape characters, normalizes whitespace, and caps length.
Report writers additionally escape the cleaned text for their output format.
"""

from __future__ import annotations

import re

# Complete ANSI/OSC escape sequences, including CSI color codes and OSC title sets.
_ANSI_ESCAPE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
# Zero-width and other invisible format characters that can hide text.
_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u2060\ufeff]")

# C0 control characters except tab/newline are always unsafe; DEL too.
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# C1 control range (U+0080..U+009F) and common bidi overrides/isolates.
_C1_AND_BIDI = re.compile(r"[\u0080-\u009f\u202a-\u202e\u2066-\u2069]")
# Collapse any run of whitespace (incl. newlines/tabs) into a single space.
_WS = re.compile(r"\s+")

MAX_FIELD_LEN = 2000


def clean(value, max_len: int = MAX_FIELD_LEN) -> str:
    """Return a safe single-line string for display/report rendering."""
    if value is None:
        return ""
    s = str(value)
    # Drop complete ANSI/OSC escape sequences before removing stray control bytes.
    s = _ANSI_ESCAPE.sub("", s)
    s = _CONTROL.sub("", s)
    s = _C1_AND_BIDI.sub("", s)
    s = _ZERO_WIDTH.sub("", s)
    s = _WS.sub(" ", s).strip()
    if max_len and len(s) > max_lens:
        s = s[:max_len] + "․"
    return s
