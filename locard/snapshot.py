"""Read-only views of the sensor for display, copied so callers can retain them."""

from __future__ import annotations

import re
from dataclasses import dataclass

from locard.detectors.agent_loop import LoopState
from locard.events import ProcKey
from locard.report import Evidence

# T1 design caps the displayed tree at 50 nodes, including its enrolled root.
MAX_SNAPSHOT_NODES = 50

# L5 revised test list and D3: these are the display kinds and per-root limits.
ACTIVITY_KINDS = ("exec", "connect", "open")
MAX_ACTIVITY_ITEMS = 20
MAX_ACTIVITY_CHARS = 120

# L5 D1: C0, DEL, C1 and surrogate code points must be escaped for display.
UNSAFE_ACTIVITY_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_ACTIVITY_CONTROL_ESCAPES = {"\n": r"\n", "\r": r"\r", "\t": r"\t"}


def _escape_activity_character(match: re.Match[str]) -> str:
    char = match[0]
    if char in _ACTIVITY_CONTROL_ESCAPES:
        return _ACTIVITY_CONTROL_ESCAPES[char]
    code = ord(char)
    if code <= 0x9F:
        return f"\\x{code:02x}"
    # L5 owner answer Q1: show surrogateescape's original byte.
    if 0xDC80 <= code <= 0xDCFF:
        return f"\\x{code - 0xDC00:02x}"
    return f"\\u{code:04x}"


def escape_unsafe_text(text: str) -> str:
    """Visibly escape terminal controls and surrogate code points."""
    return UNSAFE_ACTIVITY_CHARS.sub(_escape_activity_character, text)


def sanitise_activity_text(text: str, *, limit: int = MAX_ACTIVITY_CHARS) -> str:
    """Visibly escape unsafe characters, then truncate by character count."""
    if limit <= 0:
        return ""
    # Escaping only grows the text, so this prefix suffices to detect truncation.
    escaped = escape_unsafe_text(text[: limit + 1])
    return escaped[: limit - 1] + "…" if len(escaped) > limit else escaped


@dataclass(frozen=True)
class ActivityItem:
    """One event in an enrolled tree, retained for local display."""

    ts_ns: int
    kind: str
    key: ProcKey
    identity: str
    text: str
    label: str | None


@dataclass(frozen=True)
class NodeSnapshot:
    """A process identity and its relationship to the rest of the tree."""

    key: ProcKey
    parent: ProcKey | None
    identity: str


@dataclass(frozen=True)
class RootSnapshot:
    """An enrolled tree and its detection state at the snapshot time."""

    key: ProcKey
    identity: str
    chain: tuple[str, ...]
    ai_tool: str | None
    total_bits: float
    threshold_bits: float
    evidence: tuple[Evidence, ...]
    loop: LoopState | None
    nodes: tuple[NodeSnapshot, ...]
    activity: tuple[ActivityItem, ...] = ()


@dataclass(frozen=True)
class Snapshot:
    """Enrolled trees and pipeline counters at the snapshot time."""

    roots: tuple[RootSnapshot, ...]
    events: int
    enrolled_roots: int
    live_roots: int
