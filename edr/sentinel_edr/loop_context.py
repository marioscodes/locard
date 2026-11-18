"""Apply causal workspace corroboration to at most one loop finding per image.

The context retains only process keys and event times. Prefix findings use
delivery time because the sensor reconstructs them at enrollment.
"""
from __future__ import annotations

from dataclasses import replace

from sentinel_edr.detectors.base import Finding
from sentinel_edr.events import ProcKey

# B25v lock: unfitted judgement, unverified as a likelihood ratio.
CONTEXT_BITS = 1.5


class LoopContext:
    def __init__(self) -> None:
        self._workspace: dict[ProcKey, int] = {}
        self._used: set[ProcKey] = set()

    def observe_workspace(self, key: ProcKey, ts_ns: int) -> None:
        self._workspace.setdefault(key, ts_ns)

    def forget(self, key: ProcKey) -> None:
        self._workspace.pop(key, None)
        self._used.discard(key)

    def adjust(self, finding: Finding, emit_ns: int | None) -> Finding:
        root = finding.root
        if finding.detector != "agent_loop" or root is None or root in self._used:
            return finding
        now = finding.ts_ns if emit_ns is None else emit_ns
        workspace = self._workspace.get(root)
        if workspace is None or workspace > now:
            return finding
        self._used.add(root)
        return replace(
            finding,
            bits=finding.bits + CONTEXT_BITS,
            detail=f"+{CONTEXT_BITS:g} bits: workspace reader-dispatcher context (unfitted)",
        )
