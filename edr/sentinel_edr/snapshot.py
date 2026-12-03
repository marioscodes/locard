"""Read-only views of the sensor for display, copied so callers can retain them."""

from __future__ import annotations

from dataclasses import dataclass

from sentinel_edr.detectors.agent_loop import LoopState
from sentinel_edr.events import ProcKey
from sentinel_edr.report import Evidence

# T1 design caps the displayed tree at 50 nodes, including its enrolled root.
MAX_SNAPSHOT_NODES = 50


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


@dataclass(frozen=True)
class Snapshot:
    """Enrolled trees and pipeline counters at the snapshot time."""

    roots: tuple[RootSnapshot, ...]
    events: int
    enrolled_roots: int
    live_roots: int
