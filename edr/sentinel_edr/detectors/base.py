"""Common detector interface and Finding record for the sensor pipeline (T20).

What: defines ``Finding`` (one detection or signal from a detector) and the
``Detector`` protocol that every stateful detector implements.

Why it is built this way:
- Detectors are decoupled from reporting and fusion. Each detector turns
  process-tree events into ``Finding`` records; ``Pipeline`` decides whether a
  finding is sent immediately (when ``event_type`` is set) or counted/fused
  later (when ``event_type`` is ``None``, T24).
- Per-tree state lives inside each detector, so ``Pipeline.tick`` only needs to
  call ``forget(root)`` when ``ProcessTree.prune`` removes an exited root (E80).
- Labels and details are checked downstream by ``report.build_event`` (E34, E59).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from sentinel_edr.events import AnyEvent, ProcKey
from sentinel_edr.tree import Node


@dataclass(frozen=True)
class Finding:
    """One detection or evidence item emitted by a detector."""

    detector: str  # one of report.DETECTORS
    root: ProcKey | None  # enrolled tree root; None only for an unenrolled canary touch
    subject: ProcKey  # process whose chain is reported
    ts_ns: int
    bits: float
    detail: str  # <= 120 chars, labels not paths (E34, E59)
    event_type: str | None  # report.EDR_EVENT_TYPES to send now; None: fusion only (T24)
    domain: str | None = None
    ai_tool: str | None = None  # vendor (E70)


class Detector(Protocol):
    """Protocol implemented by pluggable detectors wired into ``Pipeline``."""

    name: str

    def observe(self, ev: AnyEvent, node: Node, root: ProcKey | None) -> list[Finding]:
        """Inspect one event on ``node`` (inside enrolled ``root``, or ``None``)."""
        ...

    def tick(self, now_ns: int) -> list[Finding]:
        """Advance time to ``now_ns`` and close any expired windows."""
        ...

    def forget(self, root: ProcKey) -> None:
        """Drop per-tree state held for an exited, pruned enrolled ``root``."""
        ...
