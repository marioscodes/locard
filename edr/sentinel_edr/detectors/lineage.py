"""Process-lineage detector: flags enrolled trees spawning unusual child programs (T38, E104).

What: maintains a per-root set of distinct ``(parent, child)`` process-spawn edges observed
inside each enrolled tree and emits one ``Finding`` (with ``event_type=None`` for fusion)
when at least ``min_edges`` distinct edges exceed ``tau`` bits of surprise under a fitted
``LineageModel``.

Why it is built this way:
- **One-class model.** ``LineageModel`` is fitted only on benign and AI-without-agent
  recordings, never on ``class: agent`` runs. That teaches the sensor what normal programs
  and legitimate AI clients launch instead of memorising ``agent-sim``'s own command
  patterns as "what an agent looks like".
- **The blend formula.** For an enrolled AI tree,
  ``P1(c | p) = (n1(p, c) + alpha * P0(c | p)) / (n1(p) + alpha)``, where ``P0(c | p)``
  is the Laplace-smoothed probability of child ``c`` given parent ``p`` across non-enrolled
  spawns (backing off to the Laplace-smoothed unigram ``P(c)`` when ``p`` has never been
  seen anywhere). Blending with ``alpha = 5`` keeps rarely seen enrolled parents anchored
  to normal Linux spawn behaviour instead of overreacting to small sample counts.
- **Why distinct edges (not a rate).** The agent-loop detector (T23) already measures how
  *fast* a tree spawns processes; lineage asks *what kinds* of programs it starts. Running
  ``grep`` 50 times in a loop is a single edge (``shell→grep``), whereas spawning
  ``shell→grep``, ``shell→sed``, ``shell→awk`` shows breadth across unfamiliar tools.
- **Why out-of-vocabulary children keep raw identities (E109).** When the benign corpus is
  small, multiple unseen tools (``curl``, ``nc``, ``base64``) share the single ``other``
  probability bucket. Counting distinct normalized raw child names under ``other`` (capped
  at ``min_edges``) keeps the probability model unchanged while preserving breadth.
- **Merge state (E110, E116).** When enrollment absorbs a lower root into a higher ancestor,
  ``forget(lower)`` moves ``seen_edges``, ``other_edges``, ``surprising_edges`` (in
  first-seen order), and ``alarmed`` into ``root_of(lower)`` so split trees neither lose
  combined evidence nor alarm twice. If the merged edges reach ``min_edges`` inside
  ``forget(lower)``, the alarm appears on the root's next ``observe(...)`` event (with that
  event's timestamp), not during ``forget``.
- **Memory bound & threshold tuning (E122).** Per-root state is bounded by at most
  ``(|V| + 1)^2`` vocabulary edges plus at most ``min_edges`` raw ``other`` identities.
  ``tau`` and ``min_edges`` are chosen on the tune split's agent runs (maximising Wilson
  weight over the 12-point grid, E122) — not fitted on benign only — while
  ``LineageModel`` stays one-class (benign + ``ai-no-agent`` fit split only).
  Leave-one-scenario-out (``tools/fit_lineage.py``) guards the benign fit against
  vocabulary overfitting.
- **Why the weight comes from interval bounds.** The fusion weight
  ``w = max(0, log2(TPR_lower / FPR_upper))`` uses the lower bound of the 95% Wilson
  interval on true positives and the upper bound on false positives. On small tuning splits,
  raw ``TPR / FPR`` exaggerates certainty (and divides by zero when ``FP = 0``); using the
  conservative interval bounds keeps the weight honest.
"""

from __future__ import annotations

import json
import math
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from sentinel_edr.config import config_path
from sentinel_edr.detectors.base import Finding
from sentinel_edr.events import AnyEvent, Exec, ProcKey
from sentinel_edr.tree import Node

# E18 / config/identity.toml [interpreter.shell]: bare interactive/inline shell names
# collapse to one identity so bash/sh/dash/zsh pool together and deduplicate.
SHELL_IDENTITIES: frozenset[str] = frozenset({"bash", "sh", "dash", "zsh"})
SHELL_BUCKET = "shell"
OTHER_BUCKET = "other"

# Evidence detail limit in edr/schema/event.schema.json (E34).
MAX_DETAIL_CHARS = 120

_PARAM_NAMES = ("tau", "min_edges", "weight")


def normalize_identity(name: str) -> str:
    """Collapse bare shell identities (``bash``, ``sh``, ``dash``, ``zsh``) to ``shell``."""
    return SHELL_BUCKET if name in SHELL_IDENTITIES else name


@dataclass(frozen=True)
class LineageConfig:
    """Configuration for ``LineageDetector`` loaded from ``lineage.toml``."""

    tau: float
    min_edges: int
    weight: float


def _read_param(data: dict, cfg_path: Path, name: str) -> float | int:
    entry = data.get(name)
    if not isinstance(entry, dict):
        raise ValueError(f"{cfg_path}: missing [{name}] table")
    source = entry.get("source")
    if not isinstance(source, str) or not source.strip():
        raise ValueError(f"{cfg_path}: [{name}] is missing a non-empty 'source' (E23 R4)")
    value = entry.get("value")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{cfg_path}: [{name}].value must be a number, got {value!r}")
    if not math.isfinite(float(value)):
        raise ValueError(f"{cfg_path}: [{name}].value must be finite, got {value!r}")
    return value


def _require_int(value: float | int, cfg_path: Path, name: str, *, minimum: int) -> int:
    if not isinstance(value, int):
        raise ValueError(f"{cfg_path}: [{name}].value must be an integer, got {value!r}")
    if value < minimum:
        raise ValueError(f"{cfg_path}: {name} must be >= {minimum}, got {value}")
    return value


def load_lineage_config(path: Path | None = None) -> LineageConfig:
    """Load ``LineageConfig`` from ``lineage.toml`` (default: config directory)."""
    cfg_path = Path(path) if path is not None else config_path("lineage.toml")
    with open(cfg_path, "rb") as f:
        data = tomllib.load(f)

    raw = {name: _read_param(data, cfg_path, name) for name in _PARAM_NAMES}
    tau = float(raw["tau"])
    min_edges = _require_int(raw["min_edges"], cfg_path, "min_edges", minimum=1)
    weight = float(raw["weight"])

    if tau < 0.0:
        raise ValueError(f"{cfg_path}: tau must be >= 0, got {tau}")
    if weight < 0.0:
        raise ValueError(f"{cfg_path}: weight must be >= 0, got {weight}")

    return LineageConfig(
        tau=tau,
        min_edges=min_edges,
        weight=weight,
    )


@dataclass(frozen=True)
class LineageModel:
    """One-class conditional edge model ``P1(child | parent)`` blended with prior ``P0``."""

    vocab: frozenset[str]
    n1: dict[tuple[str, str], int]
    n0: dict[tuple[str, str], int]
    alpha: float = 5.0

    _n1_parent: dict[str, int] = field(init=False, repr=False, compare=False)
    _n0_parent: dict[str, int] = field(init=False, repr=False, compare=False)
    _n0_child: dict[str, int] = field(init=False, repr=False, compare=False)
    _n0_total: int = field(init=False, repr=False, compare=False)
    _num_outcomes: int = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.alpha <= 0.0 or not math.isfinite(self.alpha):
            raise ValueError(f"alpha must be finite and > 0, got {self.alpha!r}")
        if OTHER_BUCKET in self.vocab:
            raise ValueError(f"{OTHER_BUCKET!r} is an implicit bucket and must not be in vocab")

        object.__setattr__(self, "vocab", frozenset(self.vocab))
        object.__setattr__(self, "n1", dict(self.n1))
        object.__setattr__(self, "n0", dict(self.n0))

        n1_parent: dict[str, int] = {}
        for (parent, _child), count in self.n1.items():
            if count < 0:
                raise ValueError(f"negative n1 count for {(parent, _child)}: {count}")
            n1_parent[parent] = n1_parent.get(parent, 0) + count

        n0_parent: dict[str, int] = {}
        n0_child: dict[str, int] = {}
        n0_total = 0
        for (parent, child), count in self.n0.items():
            if count < 0:
                raise ValueError(f"negative n0 count for {(parent, child)}: {count}")
            n0_parent[parent] = n0_parent.get(parent, 0) + count
            n0_child[child] = n0_child.get(child, 0) + count
            n0_total += count

        object.__setattr__(self, "_n1_parent", n1_parent)
        object.__setattr__(self, "_n0_parent", n0_parent)
        object.__setattr__(self, "_n0_child", n0_child)
        object.__setattr__(self, "_n0_total", n0_total)
        # Outcomes are the explicit vocabulary plus the implicit "other" bucket (E104).
        object.__setattr__(self, "_num_outcomes", len(self.vocab) + 1)

    def bucket(self, identity: str) -> str:
        """Normalize shells and map identities outside ``vocab`` to ``other``."""
        norm = normalize_identity(identity)
        return norm if norm in self.vocab else OTHER_BUCKET

    def edge_prob(self, parent: str, child: str) -> float:
        """Return ``P1(child | parent)`` blended toward ``P0(child | parent)`` (or unigram)."""
        p = self.bucket(parent)
        c = self.bucket(child)

        n0_p = self._n0_parent.get(p, 0)
        if n0_p > 0:
            p0 = (self.n0.get((p, c), 0) + 1.0) / (n0_p + self._num_outcomes)
        else:
            # Unseen parent backs off to the Laplace-smoothed unigram child probability.
            p0 = (self._n0_child.get(c, 0) + 1.0) / (self._n0_total + self._num_outcomes)

        n1_p = self._n1_parent.get(p, 0)
        return (self.n1.get((p, c), 0) + self.alpha * p0) / (n1_p + self.alpha)

    def edge_bits(self, parent: str, child: str) -> float:
        """Return surprise ``-log2(P1(child | parent))`` in bits."""
        prob = self.edge_prob(parent, child)
        return 0.0 if prob >= 1.0 else -math.log2(prob)


def _decode_counts(entries: object, path: Path, field_name: str) -> dict[tuple[str, str], int]:
    if not isinstance(entries, list):
        raise ValueError(f"{path}: {field_name} must be a list")
    counts: dict[tuple[str, str], int] = {}
    for item in entries:
        if not isinstance(item, dict):
            raise ValueError(f"{path}: {field_name} entries must be objects")
        parent = item.get("parent")
        child = item.get("child")
        count = item.get("count")
        if not isinstance(parent, str) or not isinstance(child, str):
            raise ValueError(f"{path}: {field_name} entry needs string parent/child: {item!r}")
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise ValueError(f"{path}: {field_name} count must be non-negative int: {item!r}")
        counts[(parent, child)] = count
    return counts


def load_lineage_model(path: Path | None = None) -> LineageModel:
    """Load ``LineageModel`` from ``lineage_model.json`` (default: config directory)."""
    model_path = Path(path) if path is not None else config_path("lineage_model.json")
    data = json.loads(model_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{model_path}: expected a JSON object")

    vocab_raw = data.get("vocab")
    if not isinstance(vocab_raw, list) or not all(isinstance(v, str) for v in vocab_raw):
        raise ValueError(f"{model_path}: vocab must be a list of strings")

    alpha_raw = data.get("alpha", 5.0)
    if isinstance(alpha_raw, bool) or not isinstance(alpha_raw, (int, float)):
        raise ValueError(f"{model_path}: alpha must be a number, got {alpha_raw!r}")

    return LineageModel(
        vocab=frozenset(vocab_raw),
        n1=_decode_counts(data.get("n1", []), model_path, "n1"),
        n0=_decode_counts(data.get("n0", []), model_path, "n0"),
        alpha=float(alpha_raw),
    )


def save_lineage_model(model: LineageModel, path: Path) -> None:
    """Serialize ``LineageModel`` to JSON for ``config/lineage_model.json``."""

    def _encode(counts: Mapping[tuple[str, str], int]) -> list[dict[str, object]]:
        return [
            {"parent": parent, "child": child, "count": count}
            for (parent, child), count in sorted(counts.items())
        ]

    payload = {
        "alpha": model.alpha,
        "vocab": sorted(model.vocab),
        "n1": _encode(model.n1),
        "n0": _encode(model.n0),
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


@dataclass
class _RootState:
    """Per-root deduplicated surprising-edge state (<= (|V|+1)^2 + min_edges)."""

    seen_edges: set[tuple[str, str]] = field(default_factory=set)
    other_edges: set[tuple[str, str]] = field(default_factory=set)
    surprising_edges: list[tuple[str, str]] = field(default_factory=list)
    alarmed: bool = False


def _format_detail(edges: Sequence[tuple[str, str]], max_chars: int = MAX_DETAIL_CHARS) -> str:
    """Take edges while they fit within ``max_chars``, then append ``+N more``."""
    prefix = f"started {len(edges)} kinds of program AI clients don't normally start: "
    # Defensive '/' scrub in case a caller bypasses ProcessTree's R1 identity check.
    edge_strs = [f"{p}→{c}".replace("/", "_") for p, c in edges]
    full = prefix + ", ".join(edge_strs)
    if len(full) <= max_chars:
        return full

    kept: list[str] = []
    for idx, edge_str in enumerate(edge_strs):
        remaining = len(edge_strs) - (idx + 1)
        suffix = f", +{remaining} more" if remaining > 0 else ""
        if len(prefix + ", ".join([*kept, edge_str]) + suffix) <= max_chars:
            kept.append(edge_str)
        else:
            break

    if kept:
        return prefix + ", ".join(kept) + f", +{len(edge_strs) - len(kept)} more"

    suffix = f", +{len(edge_strs) - 1} more" if len(edge_strs) > 1 else ""
    keep = max(0, max_chars - len(prefix) - len(suffix) - 1)
    return (prefix + edge_strs[0][:keep] + "…" + suffix)[:max_chars]


class LineageDetector:
    """Detect enrolled trees spawning >= ``min_edges`` distinct surprising child edges."""

    name = "lineage"

    def __init__(
        self,
        cfg: LineageConfig,
        model: LineageModel,
        *,
        root_of: Callable[[ProcKey], ProcKey | None] | None = None,
        wire_name: Callable[[str], str] | None = None,
    ) -> None:
        self._cfg = cfg
        self._model = model
        self._root_of = root_of
        self._wire_name = wire_name if wire_name is not None else lambda name: name
        self._roots: dict[ProcKey, _RootState] = {}

    def observe(self, ev: AnyEvent, node: Node, root: ProcKey | None) -> list[Finding]:
        """Record one distinct ``(parent, child)`` exec edge inside ``root`` and alarm once."""
        if root is None:
            return []

        state = self._roots.get(root)
        if state is not None and state.alarmed:
            return []

        if isinstance(ev, Exec) and node.key != root and node.parent is not None and node.parent_identity_at_spawn is not None:
            parent_bucket = self._model.bucket(node.parent_identity_at_spawn)
            child_norm = normalize_identity(node.identity)
            child_bucket = self._model.bucket(child_norm)

            if self._model.edge_bits(parent_bucket, child_bucket) > self._cfg.tau:
                if state is None:
                    state = _RootState()
                    self._roots[root] = state
                if child_bucket == OTHER_BUCKET:
                    edge = (parent_bucket, child_norm)
                    if edge not in state.other_edges and len(state.other_edges) < self._cfg.min_edges:
                        state.other_edges.add(edge)
                        state.surprising_edges.append(edge)
                else:
                    edge = (parent_bucket, child_bucket)
                    if edge not in state.seen_edges:
                        state.seen_edges.add(edge)
                        state.surprising_edges.append(edge)

        if state is None or len(state.surprising_edges) < self._cfg.min_edges:
            return []

        state.alarmed = True
        # Convert before fitting the detail, keeping plain names for scoring and deduplication.
        wire_edges = [(self._wire_name(parent), self._wire_name(child))
                      for parent, child in state.surprising_edges]
        return [
            Finding(
                detector=self.name,
                root=root,
                subject=root,
                ts_ns=ev.ts_ns,
                bits=self._cfg.weight,
                detail=_format_detail(wire_edges),
                event_type=None,
            )
        ]

    def tick(self, now_ns: int) -> list[Finding]:
        """Lineage has no time windows; nothing expires on tick."""
        del now_ns
        return []

    def forget(self, root: ProcKey) -> None:
        """Drop per-tree state on prune, or move it to ``root_of(root)`` on merge (E110)."""
        state = self._roots.pop(root, None)
        if state is None:
            return
        new_root = self._root_of(root) if self._root_of is not None else None
        if new_root is None or new_root == root:
            return

        target = self._roots.setdefault(new_root, _RootState())
        target.alarmed = target.alarmed or state.alarmed
        if target.alarmed:
            return

        # Iterate surprising_edges (list) rather than sets so detail order is hash-seed independent.
        for edge in state.surprising_edges:
            if edge in state.other_edges:
                if edge not in target.other_edges and len(target.other_edges) < self._cfg.min_edges:
                    target.other_edges.add(edge)
                    target.surprising_edges.append(edge)
            elif edge not in target.seen_edges:
                target.seen_edges.add(edge)
                target.surprising_edges.append(edge)
