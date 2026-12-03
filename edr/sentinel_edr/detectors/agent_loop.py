"""Agent-loop detector: CUSUM on new processes inside an enrolled tree (T23, E73, E75, E91).

What: counts non-thread ``Fork`` events inside each enrolled process tree over fixed
event-time windows (``window_s``), scores each window against a fitted non-agent
baseline using ``robust_z``, and accumulates an upper CUSUM statistic ``S``. When
``S > h``, emits one ``Finding`` in bits (``delta * S / ln 2``) and resets ``S = 0``.

Why it is built this way:
- **Process spawns as v1 turn signal (E75).** Real coding agents reuse one persistent
  HTTPS connection, so model calls are invisible to connection events; the visible
  loop footprint is spawning commands inside the enrolled tree.
- **Event-time windows and ticks.** Windows close on ``ev.ts_ns`` or ``tick(now_ns)``
  so replay and live operation produce identical counts, and empty windows decay ``S``.
- **Whole-excursion detail and root subject (E91).** Detail ``"<n> commands in <t> s"``
  spans the whole excursion since ``S`` last left 0 so the text matches the accumulated
  bits. ``subject`` is the enrolled tree root because the alarm is about the agent and
  the root outlives short-lived child commands (E84).
"""

from __future__ import annotations

import math
import tomllib
from dataclasses import dataclass
from pathlib import Path

from sentinel_edr.config import config_path
from sentinel_edr.detectors.base import Finding
from sentinel_edr.events import AnyEvent, Fork, ProcKey
from sentinel_edr.stats import cusum_step, robust_z
from sentinel_edr.tree import Node

NS_PER_SECOND = 1_000_000_000

_PARAM_NAMES = ("window_s", "median", "mad", "sigma_min", "c", "delta", "h")


@dataclass(frozen=True)
class AgentLoopConfig:
    """Configuration for ``AgentLoopDetector`` loaded from ``agent_loop.toml``."""

    window_s: float
    median: float
    mad: float
    sigma_min: float
    c: float
    delta: float
    h: float


@dataclass(frozen=True)
class LoopState:
    """A copy of a root's CUSUM, open window count and most recent alarm."""

    s: float
    h: float
    window_count: int
    last_alarm_s: float | None
    last_alarm_ns: int | None


@dataclass
class _RootState:
    """Per-root sliding window and CUSUM excursion state."""

    win_start_ns: int
    win_end_ns: int
    window_count: int = 0
    s: float = 0.0
    excursion_cmds: int = 0
    excursion_windows: int = 0
    last_alarm_s: float | None = None
    last_alarm_ns: int | None = None


def _read_param(data: dict, cfg_path: Path, name: str) -> float:
    entry = data.get(name)
    if not isinstance(entry, dict):
        raise ValueError(f"{cfg_path}: missing [{name}] table")
    source = entry.get("source")
    if not isinstance(source, str) or not source.strip():
        raise ValueError(f"{cfg_path}: [{name}] is missing a non-empty 'source' (E23 R4)")
    value = entry.get("value")
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValueError(f"{cfg_path}: [{name}].value must be a number, got {value!r}")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{cfg_path}: [{name}].value must be finite, got {value!r}")
    return num


def load_agent_loop_config(path: Path | None = None) -> AgentLoopConfig:
    """Load ``AgentLoopConfig`` from ``agent_loop.toml`` (default: config directory)."""
    cfg_path = Path(path) if path is not None else config_path("agent_loop.toml")
    with open(cfg_path, "rb") as f:
        data = tomllib.load(f)

    params = {name: _read_param(data, cfg_path, name) for name in _PARAM_NAMES}
    cfg = AgentLoopConfig(**params)
    if cfg.window_s <= 0.0:
        raise ValueError(f"{cfg_path}: window_s must be > 0, got {cfg.window_s}")
    if cfg.mad < 0.0:
        raise ValueError(f"{cfg_path}: mad must be >= 0, got {cfg.mad}")
    if cfg.sigma_min <= 0.0:
        raise ValueError(f"{cfg_path}: sigma_min must be > 0, got {cfg.sigma_min}")
    if cfg.c < 0.0:
        raise ValueError(f"{cfg_path}: c must be >= 0, got {cfg.c}")
    if cfg.delta <= 0.0:
        raise ValueError(f"{cfg_path}: delta must be > 0, got {cfg.delta}")
    if cfg.h < 0.0:
        raise ValueError(f"{cfg_path}: h must be >= 0, got {cfg.h}")
    return cfg


def _format_seconds(seconds: float) -> str:
    """Format duration cleanly without scientific notation for evidence detail."""
    rounded = round(seconds, 6)
    if rounded.is_integer():
        return str(int(rounded))
    return f"{rounded:.6f}".rstrip("0").rstrip(".")


class AgentLoopDetector:
    """Detect coding-agent command bursts via per-root CUSUM over process spawns."""

    name = "agent_loop"

    def __init__(self, cfg: AgentLoopConfig) -> None:
        self._cfg = cfg
        self._window_ns = round(cfg.window_s * NS_PER_SECOND)
        if self._window_ns <= 0:
            raise ValueError(f"window_s must be >= 1 ns, got {cfg.window_s}")
        # Standard CUSUM reference value k = delta / 2 (docs/RATIONALE.md).
        self._k = cfg.delta / 2.0
        self._empty_z = robust_z(
            0.0,
            cfg.median,
            cfg.mad,
            sigma_min=cfg.sigma_min,
            c=cfg.c,
        )
        self._roots: dict[ProcKey, _RootState] = {}

    def state(self, root: ProcKey) -> LoopState | None:
        """Copy the current state for ``root`` if the detector has one."""
        state = self._roots.get(root)
        if state is None:
            return None
        return LoopState(
            s=state.s,
            h=self._cfg.h,
            window_count=state.window_count,
            last_alarm_s=state.last_alarm_s,
            last_alarm_ns=state.last_alarm_ns,
        )

    def observe(self, ev: AnyEvent, node: Node, root: ProcKey | None) -> list[Finding]:
        """Advance expired windows to ``ev.ts_ns`` and count non-thread ``Fork``s in ``root``."""
        del node  # root already identifies the enrolled tree; Finding.subject = root (E91).
        findings = self.tick(ev.ts_ns)
        if root is not None:
            findings.extend(self.observe_root(ev, root))
        return findings

    def observe_root(self, ev: AnyEvent, root: ProcKey) -> list[Finding]:
        """Replay an observation without advancing the other roots' clocks."""
        state = self._roots.get(root)
        if state is None:
            state = _RootState(
                win_start_ns=ev.ts_ns,
                win_end_ns=ev.ts_ns + self._window_ns,
            )
            self._roots[root] = state

        findings = self._advance_root(root, state, ev.ts_ns)
        if isinstance(ev, Fork) and not ev.is_thread:
            state.window_count += 1
        return findings

    def tick_root(self, root: ProcKey, now_ns: int) -> list[Finding]:
        """Finish reconstructing a root's windows up to prefix delivery."""
        state = self._roots.get(root)
        return self._advance_root(root, state, now_ns) if state is not None else []

    def tick(self, now_ns: int) -> list[Finding]:
        """Close any windows whose end is at or before ``now_ns``."""
        findings: list[Finding] = []
        for root, state in list(self._roots.items()):
            findings.extend(self._advance_root(root, state, now_ns))
        return findings

    def forget(self, root: ProcKey) -> None:
        """Drop per-tree state when ``root`` is pruned or absorbed (E80, E84)."""
        self._roots.pop(root, None)

    def _advance_root(self, root: ProcKey, state: _RootState, now_ns: int) -> list[Finding]:
        findings: list[Finding] = []
        while now_ns >= state.win_end_ns:
            finding = self._close_window(root, state)
            if finding is not None:
                findings.append(finding)
            # Fast-forward across long idle gaps once S is at 0 and empty windows keep it at 0.
            if state.s == 0.0 and self._empty_z - self._k <= 0.0:
                steps = (now_ns - state.win_start_ns) // self._window_ns
                state.win_start_ns += steps * self._window_ns
                state.win_end_ns = state.win_start_ns + self._window_ns
                break
        return findings

    def _close_window(self, root: ProcKey, state: _RootState) -> Finding | None:
        x = state.window_count
        close_ns = state.win_end_ns
        state.window_count = 0
        state.win_start_ns = close_ns
        state.win_end_ns = close_ns + self._window_ns

        z = robust_z(
            float(x),
            self._cfg.median,
            self._cfg.mad,
            sigma_min=self._cfg.sigma_min,
            c=self._cfg.c,
        )
        s_next = cusum_step(state.s, z, self._k)
        if s_next == 0.0:
            state.s = 0.0
            state.excursion_cmds = 0
            state.excursion_windows = 0
            return None

        state.excursion_cmds += x
        state.excursion_windows += 1

        if s_next > self._cfg.h:
            # Gaussian log-likelihood ratio in bits: delta * S / ln 2 (approximate for counts).
            bits = self._cfg.delta * s_next / math.log(2.0)
            duration_s = state.excursion_windows * self._cfg.window_s
            detail = f"{state.excursion_cmds} commands in {_format_seconds(duration_s)} s"
            # Keep the pre-reset score and the finding's time so snapshots can explain decay.
            state.last_alarm_s = s_next
            state.last_alarm_ns = close_ns
            state.s = 0.0
            state.excursion_cmds = 0
            state.excursion_windows = 0
            return Finding(
                detector=self.name,
                root=root,
                subject=root,
                ts_ns=close_ns,
                bits=bits,
                detail=detail,
                event_type=None,
            )

        state.s = s_next
        return None
