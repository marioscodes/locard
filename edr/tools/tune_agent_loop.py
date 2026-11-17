"""Tune the agent-loop threshold ``h`` on the tune split (T55, E146, E147).

``config/agent_loop.toml`` had ``h = 4`` "judgement until T26 tunes it". This tool replays the
recordings once per candidate ``h`` (through ``tools.evaluate.evaluate_directory``, so the
whole pipeline is used, not just the detector) and scores each ``h`` on the *tune* split with
the end-to-end metric of E146: a run counts as alarmed when it has at least one
``agent_detected`` event. The score is the conservative Wilson weight from
``tools.fit_lineage.wilson_weight``; the highest weight wins and ties go to the higher ``h``.

Why built this way: only ``h`` is tuned (E91 keeps window, delta, c and the rest); the real
config is never touched while searching (each ``h`` runs on a temporary copy); the split table
is the frozen one (E144) so one new family cannot move runs between splits; positives are the
real agents only (E147) so our own scripted agent-sim pacing cannot pull ``h`` toward our
simulator; Copilot is never a positive (E128) and is only reported once at the chosen ``h``.

Usage: ``python -m tools.tune_agent_loop RECORDINGS --split-table PATH [--grid 2,3,4]
[--positives real|all] [--write-config PATH]``
"""

from __future__ import annotations

import argparse
import logging
import shutil
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from sentinel_edr.stats import wilson_interval
from tools.evaluate import NS_PER_HOUR, RecordingResult, evaluate_directory, load_split_table
from tools.fit_lineage import wilson_weight

log = logging.getLogger(__name__)

EDR_ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = EDR_ROOT / "config"
CONFIG_NAME = "agent_loop.toml"

# E146/Q-b (Marios, Tue 17): three points on ~15 positives; finer steps would overfit. Sure: decided.
DEFAULT_GRID = (2.0, 3.0, 4.0)
# E147/Q-a: tuning positives are agy + Claude runs. Sure: decided.
REAL_AGENTS = frozenset({"agy", "claude"})
ALARM_EVENT = "agent_detected"  # E146: today exactly an agent-loop alarm (b23b diagnosis).
TUNE_SPLIT = "tune"
REPORT_SPLIT = "report"
NEGATIVE_CLASSES = frozenset({"benign", "ai-no-agent"})  # T55 card


@dataclass(frozen=True)
class GridRow:
    """Score of one candidate ``h`` on the tune split."""

    h: float
    tp: int
    pos: int
    fp: int
    neg: int
    weight: float
    fa_per_hour: float
    fa_per_hour_no_idle: float


def _is_copilot(result: RecordingResult) -> bool:
    """E128: Copilot is never a tuning positive."""
    return result.ai_agent == "copilot" or result.family == "copilot"


def is_real_agent(result: RecordingResult) -> bool:
    """E147: agy and Claude runs."""
    return result.ai_agent in REAL_AGENTS


def is_any_agent(result: RecordingResult) -> bool:
    """``--positives all``: every agent run (Copilot is still removed in ``score_grid``)."""
    return True


def _alarmed(result: RecordingResult) -> bool:
    return result.payloads_by_type.get(ALARM_EVENT, 0) > 0


def _alarm_rate(results: Sequence[RecordingResult], *, exclude_idle: bool) -> float:
    """Alarms (``agent_detected`` events) per host-hour over the given non-agent runs."""
    used = [r for r in results if not (exclude_idle and r.idle)]
    hours = sum(r.duration_ns for r in used) / NS_PER_HOUR
    if hours <= 0.0:
        return 0.0
    return sum(r.payloads_by_type.get(ALARM_EVENT, 0) for r in used) / hours


def score_grid(
    results_by_h: Mapping[float, Sequence[RecordingResult]],
    *,
    is_positive: Callable[[RecordingResult], bool],
) -> list[GridRow]:
    """Score every ``h`` on the tune split (E146); rows follow the order of ``results_by_h``."""
    rows: list[GridRow] = []
    for h, results in results_by_h.items():
        tune = [r for r in results if r.split == TUNE_SPLIT]
        positives = [r for r in tune if r.cls == "agent" and not _is_copilot(r) and is_positive(r)]
        negatives = [r for r in tune if r.cls in NEGATIVE_CLASSES]
        tp = sum(1 for r in positives if _alarmed(r))
        fp = sum(1 for r in negatives if _alarmed(r))
        rows.append(
            GridRow(
                h=h,
                tp=tp,
                pos=len(positives),
                fp=fp,
                neg=len(negatives),
                weight=wilson_weight(tp, len(positives), fp, len(negatives)),
                fa_per_hour=_alarm_rate(negatives, exclude_idle=False),
                fa_per_hour_no_idle=_alarm_rate(negatives, exclude_idle=True),
            )
        )
    return rows


def pick(rows: Sequence[GridRow]) -> GridRow:
    """Highest weight; ties go to the higher ``h`` (E146)."""
    return max(rows, key=lambda r: (r.weight, r.h))


def _set_h(config_text: str, h: float, source: str | None = None) -> str:
    """Rewrite only the ``value`` (and ``source`` when given) lines inside the ``[h]`` table."""
    lines = config_text.splitlines(keepends=True)
    in_h = False
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("["):
            in_h = stripped == "[h]"
            continue
        newline = "\n" if line.endswith("\n") else ""
        if in_h and stripped.startswith("value"):
            lines[i] = f"value = {h!r}{newline}"
        elif in_h and source is not None and stripped.startswith("source"):
            escaped = source.replace("\\", "\\\\").replace('"', '\\"')
            lines[i] = f'source = "{escaped}"{newline}'
    return "".join(lines)


def _evaluate_at(recordings: Path, h: float, table: Mapping[str, str]) -> list[RecordingResult]:
    """Run the pipeline with ``h`` set on a temporary copy of the config directory."""
    with tempfile.TemporaryDirectory(prefix="tune-h-") as tmp:
        config = Path(tmp) / "config"
        shutil.copytree(CONFIG_DIR, config)
        target = config / CONFIG_NAME
        target.write_text(_set_h(target.read_text(encoding="utf-8"), h), encoding="utf-8")
        return evaluate_directory(recordings, config_dir=config, split_table=table)


def _fmt_row(row: GridRow) -> str:
    return (
        f"h={row.h:g}  tp={row.tp}/{row.pos}  fp={row.fp}/{row.neg}  weight={row.weight:.2f} bits"
        f"  fa/h={row.fa_per_hour:.3g}  fa/h(no idle)={row.fa_per_hour_no_idle:.3g}"
    )


def _detected_line(label: str, runs: Sequence[RecordingResult]) -> str:
    hit = sum(1 for r in runs if _alarmed(r))
    if not runs:
        return f"{label}: 0/0"
    lo, hi = wilson_interval(hit, len(runs))
    return f"{label}: {hit}/{len(runs)} (95% Wilson {lo:.2f}-{hi:.2f})"


def _report_lines(
    results: Sequence[RecordingResult], is_positive: Callable[[RecordingResult], bool]
) -> list[str]:
    """Report split and Copilot at the chosen ``h`` (E146, E147, E128). Not used to choose."""
    report = [r for r in results if r.split == REPORT_SPLIT]
    agents = [r for r in report if r.cls == "agent" and not _is_copilot(r) and is_positive(r)]
    negatives = [r for r in report if r.cls in NEGATIVE_CLASSES]
    copilot = [r for r in results if r.cls == "agent" and _is_copilot(r)]
    sim = [r for r in results if r.cls == "agent" and not _is_copilot(r) and not is_real_agent(r)]
    return [
        _detected_line("report split, agents detected", agents)
        + f"; false alarms/h {_alarm_rate(negatives, exclude_idle=False):.3g}"
        f" (excluding idle {_alarm_rate(negatives, exclude_idle=True):.3g})",
        # Copilot has no tune/report meaning (E128): all its runs, one line.
        _detected_line("copilot (all splits, never tuned on)", copilot),
        _detected_line("other non-real agents (e.g. agent-sim, all splits, E147)", sim),
    ]


def _parse_grid(text: str) -> list[float]:
    return [float(part) for part in text.split(",") if part.strip()]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tune agent-loop h on the tune split (T55).")
    parser.add_argument("recordings", type=Path)
    parser.add_argument("--split-table", type=Path, required=True)
    parser.add_argument("--grid", default=",".join(f"{h:g}" for h in DEFAULT_GRID))
    parser.add_argument("--positives", choices=("real", "all"), default="real")
    parser.add_argument("--write-config", type=Path, default=None)
    args = parser.parse_args(argv)

    table = load_split_table(args.split_table)
    is_positive = is_real_agent if args.positives == "real" else is_any_agent
    results_by_h = {h: _evaluate_at(args.recordings, h, table) for h in _parse_grid(args.grid)}
    rows = score_grid(results_by_h, is_positive=is_positive)
    for row in rows:
        print(_fmt_row(row))
    best = pick(rows)
    print(f"chosen: {_fmt_row(best)}")
    for line in _report_lines(results_by_h[best.h], is_positive):
        print(line)

    if args.write_config is not None:
        source = (
            f"fitted on tune split (E146): h={best.h:g}, tp={best.tp}/{best.pos}, "
            f"fp={best.fp}/{best.neg}, weight={best.weight:.2f} bits"
        )
        path: Path = args.write_config
        path.write_text(_set_h(path.read_text(encoding="utf-8"), best.h, source), encoding="utf-8")
        print(f"wrote h={best.h:g} to {path}")
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    sys.exit(main())
