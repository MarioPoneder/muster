"""Text that other programs wrote, made safe to show.

MCP server names, config values, paths and the findings of the other tools all end up in a report. Whoever
wrote them chose the characters. A terminal obeys escape sequences, a bidirectional override reorders what is
read, and a lone surrogate cannot be written out at all. So a report keeps no control character, no format
character, no surrogate and no line separator: each one is spelled out, as `<U+001B>`.

Letters and marks are kept, also the few that show nothing, such as the Hangul fillers and the variation
selectors. They cannot steer a terminal or break a line. Telling a name from its look-alike is not done here.
"""

from __future__ import annotations

import os
import sys
import unicodedata
from dataclasses import fields, is_dataclass
from enum import Enum

# Control characters (line breaks and tabs among them), format characters (bidirectional controls, zero-width
# characters, tag characters), surrogates, and the line and paragraph separators.
_SPELLED_OUT = {"Cc", "Cf", "Cs", "Zl", "Zp"}


def printable(text: str) -> str:
    """The text with every character of those categories spelled out. A field of a report is one line, so a line
    break is one of them."""
    if text.isascii() and text.isprintable():
        return text
    return "".join(f"<U+{ord(ch):04X}>" if unicodedata.category(ch) in _SPELLED_OUT else ch for ch in text)


def clean(value):
    """The same value with every string in it made printable. Dataclasses are changed in place."""
    if isinstance(value, Enum):
        return value
    if isinstance(value, str):
        return printable(value)
    if isinstance(value, list):
        return [clean(v) for v in value]
    if isinstance(value, tuple):
        return tuple(clean(v) for v in value)
    if isinstance(value, dict):
        return {clean(k): clean(v) for k, v in value.items()}
    if is_dataclass(value) and not isinstance(value, type):
        for f in fields(value):
            setattr(value, f.name, clean(getattr(value, f.name)))
    return value


def prepare_streams(streams=None) -> None:
    """Make standard output and standard error able to carry any report.

    On Windows a pipe or a file gets the legacy code page, and a character outside it raises. Such a stream is
    switched to UTF-8, unless PYTHONIOENCODING says what the user wants. Whatever the encoding, a character it
    cannot carry is written as an escape and never raises.
    """
    for stream in streams if streams is not None else (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            encoding = (getattr(stream, "encoding", "") or "").lower().replace("-", "").replace("_", "")
            if encoding != "utf8" and not stream.isatty() and not os.environ.get("PYTHONIOENCODING"):
                reconfigure(encoding="utf-8", errors="backslashreplace")
            else:
                reconfigure(errors="backslashreplace")
        except (OSError, ValueError, LookupError):
            pass
