"""Fusion evidence ledger: combine per-tree detector findings into ``agent_detected`` (T24, E73, E93, E105).

What a bit is:
    Evidence is measured in bits, the base-2 log-likelihood ratio
    ``log2(P(signal | agent) / P(signal | not agent))``. Each +1 bit doubles the
    likelihood ratio, and 10 bits multiplies the prior odds that a process tree is
    an agent by about 1000 (2^10 = 1024). Only ``agent_loop`` bits come from a
    statistical model (E91); ``taint`` and ``canary`` bits in ``config/fusion.toml``
    and detector configs are configured scores in bit units (judgement, E73, E105),
    and summing them assumes independent evidence across findings.

Half-life decay:
    At time ``t``, each stored item contributes
    ``bits_i * 2^(-(t - ts_i) / half_life)`` with a 10-minute (600 s) half-life.
    Decay is a forgetting rule (not a literal Bayesian update): recent signals carry
    full weight, while older signals halve every 10 minutes and are dropped strictly
    when ``age > 4 * half_life`` (< 1/16 remaining weight, judgement, E94) so memory
    stays bounded and unrelated old events cannot slowly accumulate.

Why 10 bits:
    With the v1 defaults (E93, E105), a single ``agent_loop`` alarm (>= 11.5 bits,
    E91) crosses 10 bits on its own; ``taint`` alone (8 bits) or ``canary`` alone
    (fusion weight 4 bits) does not, while ``taint`` + ``canary`` (8 + 4 = 12 bits
    within the decay window) crosses 10 bits.

Why once per root:
    ``agent_detected`` answers "this process tree is an AI agent", so the ledger
    emits it at most once per enrolled root (E93). On that finding, ``bits`` is the
    decayed total while ``detector`` and ``detail`` come from the strongest item at
    detection time. Individual detectors (``taint``, ``canary``) still emit their own
    events, and ``local_model`` is emitted separately because loading a local model
    is not agentic behaviour.
"""

from __future__ import annotations

import math
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

from sentinel_edr import report
from sentinel_edr.config import config_path
from sentinel_edr.detectors.base import Finding
from sentinel_edr.events import ProcKey

NS_PER_SECOND = 1_000_000_000

# Judgement (E93, E94): items older than 4 half-lives (< 1/16 weight) are dropped to bound memory.
MAX_AGE_HALF_LIVES = 4

# Judgement (E94): default local_model score (placeholder set by hand, unverified) when omitted.
DEFAULT_LOCAL_MODEL_BITS = 10.0


@dataclass(frozen=True)
class FusionConfig:
    """Configuration for ``Ledger`` and ``local_model`` loaded from ``fusion.toml``."""

    threshold_bits: float
    half_life_s: float
    counts: frozenset[str]
    local_model_bits: float = DEFAULT_LOCAL_MODEL_BITS
    weights: Mapping[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class _Item:
    """One counted evidence entry kept in a root's ledger."""

    detector: str
    bits: float
    ts_ns: int
    detail: str


def _read_table(data: dict, cfg_path: Path, name: str) -> dict:
    entry = data.get(name)
    if not isinstance(entry, dict):
        raise ValueError(f"{cfg_path}: missing [{name}] table")
    source = entry.get("source")
    if not isinstance(source, str) or not source.strip():
        raise ValueError(f"{cfg_path}: [{name}] is missing a non-empty 'source' (E23 R4)")
    if "value" not in entry:
        raise ValueError(f"{cfg_path}: [{name}] is missing 'value'")
    return entry


def _read_number(data: dict, cfg_path: Path, name: str) -> float:
    value = _read_table(data, cfg_path, name)["value"]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{cfg_path}: [{name}].value must be a number, got {value!r}")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{cfg_path}: [{name}].value must be finite, got {value!r}")
    return num


def _read_counts(data: dict, cfg_path: Path) -> frozenset[str]:
    value = _read_table(data, cfg_path, "counts")["value"]
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item in report.DETECTORS for item in value
    ):
        raise ValueError(
            f"{cfg_path}: [counts].value must be a list of known detectors, got {value!r}"
        )
    return frozenset(value)


def _read_weights(data: dict, cfg_path: Path) -> Mapping[str, float]:
    value = _read_table(data, cfg_path, "weights")["value"]
    if not isinstance(value, dict):
        raise ValueError(f"{cfg_path}: [weights].value must be a table of detector -> bits")
    weights: dict[str, float] = {}
    for det, raw in value.items():
        if not isinstance(det, str) or det not in report.DETECTORS:
            raise ValueError(f"{cfg_path}: [weights].value has unknown detector {det!r}")
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise ValueError(f"{cfg_path}: [weights].value.{det} must be a number, got {raw!r}")
        num = float(raw)
        if not math.isfinite(num) or num < 0.0:
            raise ValueError(
                f"{cfg_path}: [weights].value.{det} must be finite and >= 0, got {raw!r}"
            )
        weights[det] = num
    return MappingProxyType(weights)


def load_fusion_config(path: Path | None = None) -> FusionConfig:
    """Load ``FusionConfig`` from ``fusion.toml`` (default: config directory)."""
    cfg_path = Path(path) if path is not None else config_path("fusion.toml")
    with open(cfg_path, "rb") as f:
        data = tomllib.load(f)

    threshold_bits = _read_number(data, cfg_path, "threshold_bits")
    half_life_s = _read_number(data, cfg_path, "half_life_s")
    counts = _read_counts(data, cfg_path)
    # E94: FusionConfig keeps working if [local_model_bits] is absent from fusion.toml.
    local_model_bits = (
        _read_number(data, cfg_path, "local_model_bits")
        if "local_model_bits" in data
        else DEFAULT_LOCAL_MODEL_BITS
    )
    weights: Mapping[str, float] = (
        _read_weights(data, cfg_path) if "weights" in data else MappingProxyType({})
    )

    if threshold_bits <= 0.0:
        raise ValueError(f"{cfg_path}: threshold_bits must be > 0, got {threshold_bits}")
    if half_life_s <= 0.0:
        raise ValueError(f"{cfg_path}: half_life_s must be > 0, got {half_life_s}")
    if local_model_bits < 0.0:
        raise ValueError(f"{cfg_path}: local_model_bits must be >= 0, got {local_model_bits}")

    return FusionConfig(
        threshold_bits=threshold_bits,
        half_life_s=half_life_s,
        counts=counts,
        local_model_bits=local_model_bits,
        weights=weights,
    )


class Ledger:
    """Per-root exponentially decayed evidence ledger emitting ``agent_detected`` once."""

    def __init__(self, cfg: FusionConfig) -> None:
        self._cfg = cfg
        self._half_life_ns = cfg.half_life_s * NS_PER_SECOND
        self._max_age_ns = MAX_AGE_HALF_LIVES * self._half_life_ns
        self._items: dict[ProcKey, list[_Item]] = {}
        self._detected: set[ProcKey] = set()

    def add(self, f: Finding) -> Finding | None:
        """Record ``f`` if enrolled and counted; return ``agent_detected`` once at threshold."""
        if f.root is None or f.detector not in self._cfg.counts:
            return None
        if f.root in self._detected:
            return None

        # E105: fusion weights override a finding's standalone bits inside the ledger.
        bits = self._cfg.weights.get(f.detector, f.bits)
        items = self._live_items(f.root, f.ts_ns)
        items.append(_Item(detector=f.detector, bits=bits, ts_ns=f.ts_ns, detail=f.detail))
        self._items[f.root] = items

        scored = [(item, self._decayed_bits(item, f.ts_ns)) for item in items]
        total = sum(decayed for _, decayed in scored)
        if total < self._cfg.threshold_bits:
            return None

        self._detected.add(f.root)
        strongest_item, _ = max(scored, key=lambda pair: pair[1])
        return Finding(
            detector=strongest_item.detector,
            root=f.root,
            subject=f.root,
            ts_ns=f.ts_ns,
            bits=total,
            detail=strongest_item.detail,
            event_type="agent_detected",
        )

    def total(self, root: ProcKey, now_ns: int) -> float:
        """Return decayed evidence total in bits for ``root`` at ``now_ns``."""
        return sum(self._decayed_bits(item, now_ns) for item in self._live_items(root, now_ns))

    def evidence(self, root: ProcKey, now_ns: int) -> list[report.Evidence]:
        """Return up to 8 decayed ``Evidence`` items for ``root``, strongest first."""
        items = self._live_items(root, now_ns)
        decayed = [
            report.Evidence(
                detector=item.detector,
                bits=self._decayed_bits(item, now_ns),
                detail=item.detail,
            )
            for item in items
        ]
        decayed.sort(key=lambda item: item.bits, reverse=True)
        return decayed[: report.MAX_EVIDENCE_ITEMS]

    def merge(self, lower: ProcKey, higher: ProcKey) -> None:
        """Move ``lower``'s items and fired status to ``higher`` when an ancestor enrolls."""
        if lower == higher:
            return
        lower_items = self._items.pop(lower, None)
        if lower_items:
            self._items.setdefault(higher, []).extend(lower_items)
        if lower in self._detected:
            self._detected.discard(lower)
            self._detected.add(higher)

    def forget(self, root: ProcKey) -> None:
        """Drop all evidence and detection state for ``root``."""
        self._items.pop(root, None)
        self._detected.discard(root)

    def _decayed_bits(self, item: _Item, now_ns: int) -> float:
        age_ns = max(0, now_ns - item.ts_ns)
        return item.bits * (2.0 ** (-age_ns / self._half_life_ns))

    def _live_items(self, root: ProcKey, now_ns: int) -> list[_Item]:
        items = self._items.get(root)
        if not items:
            return []
        # E94: drop items strictly older than 4 half-lives.
        live = [item for item in items if now_ns - item.ts_ns <= self._max_age_ns]
        if live:
            self._items[root] = live
        else:
            self._items.pop(root, None)
        return live
