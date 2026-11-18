"""Offline fitting, Wilson interval weighting, and leave-one-scenario-out evaluation for T38.

What:
- ``fit_lineage(recordings_dir, ...)`` builds a one-class ``LineageModel`` and surprise
  threshold ``tau`` from ``benign`` and ``ai-no-agent`` recordings only (never ``agent``).
- ``wilson_interval`` and ``wilson_weight`` compute the conservative fusion weight in bits
  from 95% Wilson confidence bounds on TPR and FPR.
- ``tune_weight(tune_dir, model, cfg, ...)`` scores enrolled trees in a tune directory
  and computes ``wilson_weight(tp, pos, fp, neg)``.
- ``leave_one_scenario_out`` holds out one scenario at a time, refits on the rest, and
  reports the tree-level false-alarm rate per held-out scenario.

Why LOSO runs after the grid (E122, T38 fix round 3, fix A): LOSO is the guard on benign
false alarms, so it must describe the detector that ships. With ``--tune-dir`` the CLI first
picks ``(tau, min_edges)`` by tune weight among points with zero fit-split ai-no-agent alarms
(E152), then runs LOSO at exactly that point. Without
``--tune-dir`` it falls back to each fold's fitted tau. ``min_edges`` has one default only:
``config/lineage.toml`` (no built-in number here).
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from sentinel_edr.detectors.lineage import (
    OTHER_BUCKET,
    LineageConfig,
    LineageDetector,
    LineageModel,
    load_lineage_config,
    normalize_identity,
    save_lineage_model,
)
from sentinel_edr.enroll import AiSignalRules, Enrollment, load_ai_signal_rules
from sentinel_edr.events import AnyEvent, Dns, Exec, ProcKey
from sentinel_edr.netmap import NetMap
from sentinel_edr.reader import replay
from sentinel_edr.tree import ProcessTree

logger = logging.getLogger(__name__)

# E122: 12-point grid (6 tau values x 2 min_edges values) searched on the tune split.
TUNE_GRID_TAUS: tuple[float, ...] = (2.0, 3.0, 4.0, 5.0, 6.0)
TUNE_GRID_MIN_EDGES: tuple[int, ...] = (2, 3)

ALLOWED_FIT_CLASSES: frozenset[str] = frozenset({"benign", "ai-no-agent"})
POSITIVE_CLASSES: frozenset[str] = frozenset({"agent"})


@dataclass(frozen=True)
class _ExtractedEdge:
    parent: str
    child: str
    enrolled: bool
    tree_id: tuple[int, ProcKey | None]


@dataclass(frozen=True)
class _RecordingData:
    name: str
    cls: str
    scenario: str
    events: tuple[AnyEvent, ...]
    edges: tuple[_ExtractedEdge, ...]


def wilson_interval(k: int, n: int, *, z: float = 1.96) -> tuple[float, float]:
    """Return ``(lower, upper)`` 95% (for ``z=1.96``, standard normal quantile) Wilson interval."""
    if n <= 0:
        raise ValueError(f"n must be > 0, got {n}")
    if k < 0 or k > n:
        raise ValueError(f"k must satisfy 0 <= k <= n, got k={k}, n={n}")
    if z <= 0.0 or not math.isfinite(z):
        raise ValueError(f"z must be finite and > 0, got {z}")

    z2 = z * z
    denom = n + z2
    center = (k + 0.5 * z2) / denom
    margin = (z / denom) * math.sqrt(k * (n - k) / n + 0.25 * z2)
    return max(0.0, center - margin), min(1.0, center + margin)


@dataclass(frozen=True)
class GridPoint:
    """One candidate's tune score (E122) and fit-split feasibility (E152)."""

    tau: float
    min_edges: int
    weight: float
    tp: int
    pos: int
    fp: int
    neg: int
    fit_fp: int = 0
    fit_neg: int = 0
    feasible: bool = True


def wilson_weight(tp: int, pos: int, fp: int, neg: int, *, z: float = 1.96) -> float:
    """Return conservative fusion weight ``max(0, log2(TPR_lower / FPR_upper))``."""
    # E122: without positives or negatives, Wilson interval would be (0, 1) -> weight 0 + warning.
    if pos == 0 or neg == 0:
        logger.warning(
            "wilson_weight called with pos=%d, neg=%d; returning 0.0 (E122)",
            pos,
            neg,
        )
        return 0.0
    tpr_lo, _ = wilson_interval(tp, pos, z=z)
    _, fpr_hi = wilson_interval(fp, neg, z=z)
    if tpr_lo <= 0.0:
        return 0.0
    return max(0.0, math.log2(tpr_lo / fpr_hi))


def _load_recordings(
    recordings_dir: Path,
    ai_rules: AiSignalRules,
    allowed_classes: frozenset[str],
    *,
    require_scenario: bool,
) -> list[_RecordingData]:
    """Load and replay recordings whose ``class`` is in ``allowed_classes``."""
    root_dir = Path(recordings_dir)
    if not root_dir.is_dir():
        return []

    records: list[_RecordingData] = []
    for rec_idx, meta_path in enumerate(sorted(root_dir.glob("*.meta.json"))):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        cls = meta.get("class")
        if cls not in allowed_classes:
            continue
        if meta.get("split") == "probe":
            continue  # E46: probe runs never enter fit or tune numbers.
        if meta.get("split") == "prospective":
            continue  # E150: hold out these runs from fitting and tuning.
        stem = meta_path.name.removesuffix(".meta.json")
        ndjson_path = meta_path.with_name(f"{stem}.ndjson")
        if not ndjson_path.is_file():
            continue

        raw_scenario = meta.get("scenario") or meta.get("family")
        if not isinstance(raw_scenario, str) or not raw_scenario.strip():
            if require_scenario:
                raise ValueError(f"{meta_path}: missing 'scenario' and 'family'")
            scenario = stem
        else:
            scenario = raw_scenario.strip()

        events = tuple(replay(ndjson_path))
        edges = _extract_edges(rec_idx, events, ai_rules)
        records.append(
            _RecordingData(
                name=stem,
                cls=cls,
                scenario=scenario,
                events=events,
                edges=edges,
            )
        )
    return records


def _extract_edges(
    rec_idx: int,
    events: Sequence[AnyEvent],
    ai_rules: AiSignalRules,
) -> tuple[_ExtractedEdge, ...]:
    """Replay events through tree + enrollment and extract normalized ``(parent, child)`` exec edges."""
    tree = ProcessTree()
    netmap = NetMap(protect=lambda name: ai_rules.ai_destination_for(name) is not None)
    enroll = Enrollment(tree, netmap, ai_rules)
    extracted: list[_ExtractedEdge] = []

    for ev in events:
        node = tree.apply(ev)
        if node is None:
            continue
        if isinstance(ev, Dns):
            netmap.apply(ev, node.key)
        enroll.observe(ev, node)
        root = enroll.root_of(node.key)

        if not isinstance(ev, Exec):
            continue
        if node.parent is None or node.parent_identity_at_spawn is None:
            continue
        if root is not None and node.key == root:
            continue

        extracted.append(
            _ExtractedEdge(
                parent=normalize_identity(node.parent_identity_at_spawn),
                child=normalize_identity(node.identity),
                enrolled=root is not None,
                tree_id=(rec_idx, root),
            )
        )
    return tuple(extracted)


def _percentile_95(values: Sequence[float]) -> float:
    """Return the 95th percentile of ``values`` (0.0 if empty; Fable T38 design)."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = 0.95 * (len(ordered) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if ordered[lo] == ordered[hi]:
        return ordered[lo]
    frac = pos - lo
    return ordered[lo] * (1.0 - frac) + ordered[hi] * frac


def _fit_from_records(
    records: Sequence[_RecordingData],
    *,
    alpha: float,
    vocab_cap: int,
    min_scenarios: int,
) -> tuple[LineageModel, float]:
    """Build ``LineageModel`` and in-sample 95th-percentile ``tau`` from fit records."""
    if alpha <= 0.0 or not math.isfinite(alpha):
        raise ValueError(f"alpha must be finite and > 0, got {alpha}")
    if vocab_cap < 1:
        raise ValueError(f"vocab_cap must be >= 1, got {vocab_cap}")
    if min_scenarios < 1:
        raise ValueError(f"min_scenarios must be >= 1, got {min_scenarios}")

    ident_counts: Counter[str] = Counter()
    ident_scenarios: dict[str, set[str]] = {}
    for rec in records:
        for edge in rec.edges:
            for ident in (edge.parent, edge.child):
                ident_counts[ident] += 1
                ident_scenarios.setdefault(ident, set()).add(rec.scenario)

    eligible = [
        ident
        for ident, scenarios in ident_scenarios.items()
        # "other" stays an implicit bucket outside vocab even if a binary is named "other".
        if ident != OTHER_BUCKET and len(scenarios) >= min_scenarios
    ]
    # Deterministic ordering: highest count, then most scenarios, then alphabetical.
    eligible.sort(key=lambda ident: (-ident_counts[ident], -len(ident_scenarios[ident]), ident))
    vocab = frozenset(eligible[:vocab_cap])

    def bucket(ident: str) -> str:
        return ident if ident in vocab else OTHER_BUCKET

    n1: Counter[tuple[str, str]] = Counter()
    n0: Counter[tuple[str, str]] = Counter()
    distinct_edges_per_tree: dict[tuple[int, ProcKey | None], set[tuple[str, str]]] = {}

    for rec in records:
        for edge in rec.edges:
            pair = (bucket(edge.parent), bucket(edge.child))
            if edge.enrolled:
                n1[pair] += 1
            else:
                n0[pair] += 1
            distinct_edges_per_tree.setdefault(edge.tree_id, set()).add(pair)

    model = LineageModel(vocab=vocab, n1=dict(n1), n0=dict(n0), alpha=alpha)

    # In-sample 95th percentile of distinct benign fit edges per tree (leave-one-scenario-out guards it).
    enrolled_scores: list[float] = []
    all_scores: list[float] = []
    for (_rec_idx, root), edges in distinct_edges_per_tree.items():
        for parent, child in edges:
            bits = model.edge_bits(parent, child)
            all_scores.append(bits)
            if root is not None:
                enrolled_scores.append(bits)

    tau = _percentile_95(enrolled_scores if enrolled_scores else all_scores)
    return model, tau


def fit_lineage(
    recordings_dir: Path | str,
    *,
    alpha: float = 5.0,
    vocab_cap: int = 64,
    min_scenarios: int = 2,
    ai_rules: AiSignalRules | None = None,
) -> tuple[LineageModel, float]:
    """Fit ``LineageModel`` and ``tau`` on ``benign`` + ``ai-no-agent`` recordings only."""
    rules = ai_rules if ai_rules is not None else load_ai_signal_rules()
    records = _load_recordings(
        Path(recordings_dir),
        rules,
        ALLOWED_FIT_CLASSES,
        require_scenario=True,
    )
    return _fit_from_records(
        records,
        alpha=alpha,
        vocab_cap=vocab_cap,
        min_scenarios=min_scenarios,
    )


def _count_trees_and_alarms(
    rec: _RecordingData,
    model: LineageModel,
    cfg: LineageConfig,
    ai_rules: AiSignalRules,
) -> tuple[int, int]:
    """Replay ``rec`` and return ``(alarmed_enrolled_trees, total_enrolled_trees)``."""
    tree = ProcessTree()
    netmap = NetMap(protect=lambda name: ai_rules.ai_destination_for(name) is not None)
    enroll = Enrollment(tree, netmap, ai_rules)
    det = LineageDetector(cfg, model, root_of=enroll.root_of)

    alarmed_roots: set[ProcKey] = set()
    prev_roots: set[ProcKey] = set()

    for ev in rec.events:
        node = tree.apply(ev)
        if node is None:
            continue
        if isinstance(ev, Dns):
            netmap.apply(ev, node.key)
        if enroll.observe(ev, node) is not None:
            current_roots = set(enroll.roots())
            for absorbed in prev_roots - current_roots:
                det.forget(absorbed)
                if absorbed in alarmed_roots:
                    alarmed_roots.discard(absorbed)
                    merged = enroll.root_of(absorbed)
                    if merged is not None:
                        alarmed_roots.add(merged)
            prev_roots = current_roots
        root = enroll.root_of(node.key)
        for finding in det.observe(ev, node, root):
            if finding.root is not None:
                alarmed_roots.add(finding.root)

    return len(alarmed_roots), len(enroll.roots())


def _score_records(
    records: Sequence[_RecordingData],
    model: LineageModel,
    tau: float,
    min_edges: int,
    ai_rules: AiSignalRules,
    *,
    z: float = 1.96,
) -> tuple[float, int, int, int, int]:
    """Score loaded tune records at ``(tau, min_edges)`` and return ``(weight, tp, pos, fp, neg)``."""
    eval_cfg = LineageConfig(tau=tau, min_edges=min_edges, weight=1.0)
    tp = pos = fp = neg = 0
    for rec in records:
        alarmed, total = _count_trees_and_alarms(rec, model, eval_cfg, ai_rules)
        if rec.cls in POSITIVE_CLASSES:
            tp += alarmed
            pos += total
        else:
            fp += alarmed
            neg += total
    return wilson_weight(tp, pos, fp, neg, z=z), tp, pos, fp, neg


def tune_weight(
    tune_dir: Path | str,
    model: LineageModel,
    cfg: LineageConfig,
    *,
    min_edges: int | None = None,
    ai_rules: AiSignalRules | None = None,
    z: float = 1.96,
) -> tuple[float, int, int, int, int]:
    """Score enrolled trees in ``tune_dir`` and return ``(weight, tp, pos, fp, neg)``."""
    rules = ai_rules if ai_rules is not None else load_ai_signal_rules()
    effective_min_edges = cfg.min_edges if min_edges is None else min_edges
    records = _load_recordings(
        Path(tune_dir),
        rules,
        ALLOWED_FIT_CLASSES | POSITIVE_CLASSES,
        require_scenario=False,
    )
    return _score_records(records, model, cfg.tau, effective_min_edges, rules, z=z)


def tune_grid(
    tune_dir: Path | str,
    model: LineageModel,
    fitted_tau: float,
    *,
    fit_dir: Path | str | None = None,
    ai_rules: AiSignalRules | None = None,
    z: float = 1.96,
) -> tuple[GridPoint | None, list[GridPoint]]:
    """Score the E122 grid and pick the best point that passes the optional E152 fit check."""
    rules = ai_rules if ai_rules is not None else load_ai_signal_rules()
    records = _load_recordings(
        Path(tune_dir),
        rules,
        ALLOWED_FIT_CLASSES | POSITIVE_CLASSES,
        require_scenario=False,
    )
    # E152: fit-split ai-no-agent runs constrain selection while tune runs determine weight.
    fit_records: list[_RecordingData] = []
    if fit_dir is not None:
        fit_records = _load_recordings(
            Path(fit_dir), rules, frozenset({"ai-no-agent"}), require_scenario=False
        )
    taus = (*TUNE_GRID_TAUS, float(fitted_tau))
    rows: list[GridPoint] = []
    for tau in taus:
        for min_edges in TUNE_GRID_MIN_EDGES:
            weight, tp, pos, fp, neg = _score_records(records, model, tau, min_edges, rules, z=z)
            fit_fp = fit_neg = 0
            cfg = LineageConfig(tau=tau, min_edges=min_edges, weight=1.0)
            for rec in fit_records:
                alarmed, total = _count_trees_and_alarms(rec, model, cfg, rules)
                fit_fp += alarmed
                fit_neg += total
            rows.append(
                GridPoint(
                    tau=tau,
                    min_edges=min_edges,
                    weight=weight,
                    tp=tp,
                    pos=pos,
                    fp=fp,
                    neg=neg,
                    fit_fp=fit_fp,
                    fit_neg=fit_neg,
                    feasible=fit_fp == 0,  # E152: reject any point that alarms on a fit negative.
                )
            )
    if fit_dir is None:
        # E122: ties go to higher tau, then higher min_edges (fewer false alarms).
        return max(rows, key=lambda r: (r.weight, r.tau, r.min_edges)), rows
    # E152: among feasible points, prefer smaller tau on a tie, then higher min_edges.
    best = max(
        (row for row in rows if row.feasible),
        key=lambda r: (r.weight, -r.tau, r.min_edges),
        default=None,
    )
    return best, rows


def write_lineage_config(best: GridPoint, path: Path) -> None:
    """Write a ``lineage.toml`` recording the tuned ``(tau, min_edges, weight)`` choice (E122)."""
    source = (
        "fitted on tune split (agent + benign runs, E122): "
        f"maximised Wilson weight over 12-point grid (tp={best.tp}/{best.pos}, fp={best.fp}/{best.neg})"
    )
    content = (
        "# Parameters for the process-lineage detector (task T38, E122).\n"
        "# Generated by tools/fit_lineage.py --write-config.\n\n"
        "[tau]\n"
        f"value = {best.tau!r}\n"
        f"source = {json.dumps(source)}\n\n"
        "[min_edges]\n"
        f"value = {best.min_edges}\n"
        f"source = {json.dumps(source)}\n\n"
        "[weight]\n"
        f"value = {best.weight!r}\n"
        f"source = {json.dumps(source)}\n"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def leave_one_scenario_out(
    recordings_dir: Path | str,
    *,
    alpha: float = 5.0,
    vocab_cap: int = 64,
    min_scenarios: int = 2,
    tau: float | None = None,
    min_edges: int | None = None,
    ai_rules: AiSignalRules | None = None,
) -> dict[str, float]:
    """Refit holding out one scenario at a time; return tree-level false-alarm rate per scenario.

    ``tau``: ``None`` scores each fold at that fold's fitted 95th-percentile tau; a number scores
    every fold at that fixed tau (the operating point chosen by ``tune_grid``, fix A / E122).
    The model is still refit per fold, so the held-out scenario never trains the model.
    ``min_edges``: ``None`` reads ``config/lineage.toml``, the only default (review 2b).
    """
    rules = ai_rules if ai_rules is not None else load_ai_signal_rules()
    effective_min_edges = load_lineage_config().min_edges if min_edges is None else min_edges
    records = _load_recordings(
        Path(recordings_dir),
        rules,
        ALLOWED_FIT_CLASSES,
        require_scenario=True,
    )
    scenarios = sorted({rec.scenario for rec in records})

    rates: dict[str, float] = {}
    for held_out in scenarios:
        train = [rec for rec in records if rec.scenario != held_out]
        test = [rec for rec in records if rec.scenario == held_out]
        model, fold_tau = _fit_from_records(
            train,
            alpha=alpha,
            vocab_cap=vocab_cap,
            min_scenarios=min_scenarios,
        )
        cfg = LineageConfig(
            tau=fold_tau if tau is None else tau,
            min_edges=effective_min_edges,
            weight=1.0,
        )
        alarmed_trees = 0
        total_trees = 0
        for rec in test:
            alarmed, total = _count_trees_and_alarms(rec, model, cfg, rules)
            alarmed_trees += alarmed
            total_trees += total
        rates[held_out] = alarmed_trees / total_trees if total_trees > 0 else 0.0
    return rates


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for fitting the lineage model, LOSO rates, and optional tune grid."""
    ap = argparse.ArgumentParser(description="Fit the one-class lineage detector (T38)")
    ap.add_argument("recordings_dir", type=Path, help="Fit directory with *.meta.json and *.ndjson")
    ap.add_argument("--tune-dir", type=Path, default=None, help="Optional tune directory for grid")
    ap.add_argument("--alpha", type=float, default=5.0)
    ap.add_argument("--vocab-cap", type=int, default=64)
    ap.add_argument("--min-scenarios", type=int, default=2)
    ap.add_argument(
        "--min-edges",
        type=int,
        default=None,
        help="Override config/lineage.toml min_edges for LOSO (without --tune-dir only; the grid picks it otherwise)",
    )
    ap.add_argument("--out", type=Path, default=None, help="Optional JSON path to save model")
    ap.add_argument("--write-config", type=Path, default=None, help="Optional TOML path to save tuned LineageConfig")
    args = ap.parse_args(list(argv) if argv is not None else None)

    if args.write_config is not None and args.tune_dir is None:
        ap.error("--write-config requires --tune-dir")
    if args.min_edges is not None and args.tune_dir is not None:
        # Fix A (E122): with a tune dir, LOSO runs at the grid's min_edges; an override would be ignored.
        ap.error("--min-edges cannot be combined with --tune-dir (LOSO uses the grid's min_edges)")

    model, tau = fit_lineage(
        args.recordings_dir,
        alpha=args.alpha,
        vocab_cap=args.vocab_cap,
        min_scenarios=args.min_scenarios,
    )
    print(f"vocab={len(model.vocab)} n1_edges={len(model.n1)} n0_edges={len(model.n0)} fitted_tau={tau:.4f}")

    def print_loso(loso_tau: float | None, loso_min_edges: int | None) -> None:
        rates = leave_one_scenario_out(
            args.recordings_dir,
            alpha=args.alpha,
            vocab_cap=args.vocab_cap,
            min_scenarios=args.min_scenarios,
            tau=loso_tau,
            min_edges=loso_min_edges,
        )
        for scenario, rate in rates.items():
            print(f"  loso {scenario}: {rate:.4f}")

    if args.tune_dir is None:
        shown_min_edges = args.min_edges if args.min_edges is not None else load_lineage_config().min_edges
        print(f"LOSO at each fold's fitted tau, min_edges {shown_min_edges}")
        print_loso(None, args.min_edges)
    else:
        best, rows = tune_grid(args.tune_dir, model, tau, fit_dir=args.recordings_dir)
        for row in rows:
            print(
                f"  grid tau={row.tau:.4f} min_edges={row.min_edges} "
                f"tp={row.tp}/{row.pos} fp={row.fp}/{row.neg} weight={row.weight:.2f} bits "
                f"fit_fp={row.fit_fp}/{row.fit_neg} feasible={row.feasible}"
            )
        if best is None:
            # E148: without a feasible point there is no candidate for LOSO or config output.
            print("No feasible grid point: lineage should be cut (E148).")
        else:
            print(
                "chosen on tune split's agent and benign runs (E122): "
                f"tau={best.tau:.4f} min_edges={best.min_edges} "
                f"weight={best.weight:.2f} bits (tp={best.tp}/{best.pos}, fp={best.fp}/{best.neg})"
            )
            # Fix A (E122): measure LOSO at the point that ships.
            print(f"LOSO at the chosen tau {best.tau:.4f}, min_edges {best.min_edges}")
            print_loso(best.tau, best.min_edges)
            if args.write_config is not None:
                write_lineage_config(best, args.write_config)
                print(f"wrote {args.write_config}")

    if args.out is not None:
        save_lineage_model(model, args.out)
        print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
