"""Evaluation harness: replay labelled recordings through the real Pipeline (T26).

What it does:
    Replays a directory of labelled Tracee recordings (``*.ndjson`` + ``*.meta.json``)
    through ``Pipeline`` with ``default_detectors``, assigns deterministic splits, and
    reports per-agent detection rates with 95% Wilson intervals, non-agent false alarms
    per host-hour (with the rule-of-three upper bound when 0 alarms), detection delay
    from enrollment, and replay throughput / peak RSS.

Why it is built this way:
- **Same Pipeline and detectors as the live sensor (E90, E110).** Lets ``Pipeline`` wire
  its default detectors so replay follows root merges as the live sensor does.
- **Honest splits (E25, E42, E46, E118, E128, E132).** Unlabelled recordings (missing
  ``class`` or template text) go to ``unlabelled`` with a warning and are excluded from all
  metrics. Benign and ``ai-no-agent`` scripted runs split 60/20/20 **per class** (E135,
  T26 fix round 3): inside each class the families are sorted by their ``(class, family)``
  hash, the first ``round(0.6 n)`` go to ``fit``, the next ``round(0.2 n)`` to ``tune``, the
  rest to ``report`` (a class with n >= 3 families always keeps one in ``report``), so whole
  families stay together and every class is represented in the headline split
  (see docs/RATIONALE.md); scripted ``agent`` families split 50/50 into
  ``tune``/``report`` only (never ``fit``); ``agy`` goes to ``tune``; Claude night Haiku
  runs split odd-seed ``tune`` / even-seed ``report``, and Sonnet runs go to ``report``;
  ``copilot``, hand-recorded ``claude``/``human``, and other manual runs stay in ``test``
  only; ``split: probe`` runs go to ``excluded``. Headline false alarms, detection rates,
  and delay use the ``report`` split only (E120, T26 fix round 2). Claude Code detection is
  reported per model (``claude-haiku``, ``claude-sonnet``) plus a combined ``claude`` line (E136).
- **One root-finding rule (E54, E90).** Uses ``tools.scenarios.find_scenario_root`` and
  ``Pipeline.root_of`` to attribute agent-tree detections and find enrollment time.
- **Replay closes the last window (E162).** After the last event the replay ticks one
  agent-loop window (length read from the scored config), as the live sensor would; without
  it a burst in the final open window never alarms. Duration stays first-to-last event.
- **Standard library only (AGENTS.md).** Uses ``resource`` for peak RSS and ``hashlib``
  for deterministic cross-process splits.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import resource
import sys
import time
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from sentinel_edr.detectors.agent_loop import load_agent_loop_config
from sentinel_edr.events import Fork, ProcKey
from sentinel_edr.pipeline import Pipeline
from sentinel_edr.reader import iso_to_ns, replay
from sentinel_edr.report import MAX_CHAIN_LENGTH
from sentinel_edr.stats import median, wilson_interval
from tools.scenarios import RECORDINGS_DIR, find_scenario_root, load_schema

log = logging.getLogger(__name__)

# SI nanoseconds per second; Tracee timestamps and Pipeline ticks use integer ns (events.py).
NS_PER_S = 1_000_000_000
# 3600 seconds per hour; false alarms are reported per host-hour (T26 rule 4).
NS_PER_HOUR = 3600 * NS_PER_S

# T20 card: advance detector and prune windows every 1 s of event time; verified in sentinel_edr/__main__.py.
TICK_INTERVAL_NS = 1_000_000_000
# T20 card: fixed placeholder agent UUID and policy version for offline replay.
REPLAY_AGENT_ID = "00000000-0000-4000-8000-000000000000"
REPLAY_POLICY_VERSION = 1

# T26 rule 1 / E25: 60/20/20 split of (class, family) pairs into fit/tune/report.
SPLIT_FIT_BOUND = 60
SPLIT_TUNE_BOUND = 80
# E118: class agent splits 50/50 into tune/report only (never fit); bucket < 50 -> tune, else report.
AGENT_SPLIT_TUNE_BOUND = 50

# Rule of three (Hanley & Lippman-Hand 1983, JAMA 249(13):1743-1745):
# -ln(0.05) ~= 2.996 ~= 3.0 gives the 95% upper bound 3 / H on the rate for 0 alarms in H hours.
RULE_OF_THREE_NUMERATOR = 3.0

# T26 rule 3: payloads that count as detecting an agent.
DETECTION_EVENT_TYPES = frozenset({"agent_detected", "taint_flow"})
# E121: payload types that count as a false alarm on non-agent recordings (local_model is inventory).
FALSE_ALARM_EVENT_TYPES = frozenset({"agent_detected", "taint_flow", "canary_touch"})

# Review finding 6: occurred_at has ms precision while enrolled_ns is ns, so small negative
# differences (> -1 s) are clamped to 0.0; anything <= -1 s is kept and warned as a bug.
DELAY_CLAMP_FLOOR_S = -1.0

# Fixed display order for splits in text and JSON output (E118 dropped calibration; T26 round 2 adds unlabelled).
SPLIT_ORDER = ("fit", "tune", "report", "test", "prospective", "excluded", "unlabelled")  # E150
# E46 (probe -> excluded) and T26 fix round 2 finding A (unlabelled): never counted in metrics.
EXCLUDED_SPLITS = frozenset({"excluded", "unlabelled"})
# Valid scenario classes from eval/edr/scenarios/schema.toml [allowed].class (T26 fix round 2 finding A).
# E136: Claude Code families that get their own detection line.
CLAUDE_MODEL_FAMILIES = frozenset({"claude-haiku", "claude-sonnet"})
VALID_CLASSES = frozenset({"benign", "ai-no-agent", "agent"})


@dataclass(frozen=True)
class RecordingResult:
    """Replay metrics collected for a single labelled recording."""

    name: str
    cls: str
    family: str
    split: str
    events: int
    duration_ns: int
    wall_s: float
    payloads_by_type: dict[str, int]
    enrolled_ns: int | None = None
    first_detection_ns: int | None = None
    ai_agent: str | None = None
    idle: bool = False  # E144: scenario is idle.sh (host-hours with ~no activity)


@dataclass(frozen=True)
class DetectionRate:
    """Detection summary for one agent group with its 95% Wilson interval."""

    detected: int
    total: int
    rate: float
    ci_low: float
    ci_high: float


@dataclass(frozen=True)
class FalseAlarmSummary:
    """False-alarm rate per host-hour across non-agent recordings."""

    alarms: int
    host_hours: float
    rate_per_hour: float | None
    upper_bound_95: float | None
    text: str


@dataclass(frozen=True)
class DelayStats:
    """Detection delay from agent-tree enrollment to first detection payload."""

    count: int
    median_s: float | None
    max_s: float | None
    detected_total: int = 0


def _family_bucket(cls: str, family: str) -> int:
    """E42, T26 rule 1: SHA-256 over (class, family) stays stable across Python processes."""
    digest = hashlib.sha256(f"{cls}\0{family}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % 100


def assign_split(meta: Mapping[str, Any]) -> str:
    """Assign a recording to a split using the following rules in order.

    - ``split: probe`` -> ``excluded`` (E46).
    - ``split: prospective`` -> ``prospective`` (E150).
    - Missing/invalid ``class`` (not in ``VALID_CLASSES``) -> ``unlabelled`` with one warning (Finding A).
    - ``driver: human`` / ``claude``, or ``family: human`` -> ``test`` (E25, E46, E132).
    - ``agy`` -> ``tune`` (E118).
    - ``copilot`` -> ``test`` (E128).
    - Claude night runs (``runner: night-claude-v0`` / ``family: claude-haiku``) -> odd seed
      ``tune``, even seed ``report``; ``sonnet`` -> ``report``; other Claude -> ``test`` (E132, E46).
    - Other ``driver: manual`` hand recordings -> ``test`` (E25, E46).
    - Scripted ``agent`` families -> deterministic 50/50 ``tune``/``report`` hash (E118).
    - Other scripted runs -> 60/20/20 hash of ``(class, family)`` (E42, T26 rule 1). This
      single-recording form is only a fallback: ``evaluate_directory`` replaces it with the
      per-class split of ``stratified_splits`` (E135), which needs all families at once.
    """
    split = _rule_split(meta)
    if split is not None:
        return split
    cls = str(meta.get("class") or "").strip()
    bucket = _family_bucket(cls, str(meta.get("family") or ""))
    return "fit" if bucket < SPLIT_FIT_BOUND else "tune" if bucket < SPLIT_TUNE_BOUND else "report"


def _rule_split(meta: Mapping[str, Any]) -> str | None:
    """Apply the fixed rules of ``assign_split`` in order.

    Returns ``None`` for a scripted benign/ai-no-agent run: only those are split per class by
    ``stratified_splits`` (E135); all fixed rules are decided here.
    """
    # E46: probe runs are never counted in metrics.
    if meta.get("split") == "probe":
        return "excluded"
    # E150: the prospective label takes precedence over class and family splits.
    if meta.get("split") == "prospective":
        return "prospective"

    cls = str(meta.get("class") or "").strip()
    # T26 fix round 2 (Finding A): missing or template class must not fall into benign.
    if cls not in VALID_CLASSES:
        rec_name = meta.get("name") or meta.get("run_id") or "<unknown>"
        log.warning("%s: unlabelled recording (class=%r); assigning split 'unlabelled'", rec_name, meta.get("class"))
        return "unlabelled"

    driver = str(meta.get("driver") or "")
    family = str(meta.get("family") or "")
    ai_agent = str(meta.get("ai_agent") or "")
    runner = str(meta.get("runner") or "")
    model = str(meta.get("model") or "")

    # E25, E46, E132: hand recordings stay in the unseen test split.
    if driver in ("human", "claude") or family == "human":
        return "test"
    # E118: agy calibration runs go to tune.
    if ai_agent == "agy" or family == "agy":
        return "tune"
    # E128: GitHub Copilot CLI is the unseen agent harness, always test.
    if ai_agent == "copilot" or family == "copilot":
        return "test"
    # E132: Claude night runs split Haiku by seed parity and keep Sonnet in report; manual stays test (E46).
    if ai_agent == "claude" or family == "claude" or family.startswith("claude-"):
        if driver == "manual":
            return "test"
        if model == "sonnet" or family == "claude-sonnet":
            return "report"
        if runner == "night-claude-v0" or family == "claude-haiku" or model == "haiku":
            seed = meta.get("seed")
            if isinstance(seed, int) and not isinstance(seed, bool):
                return "tune" if seed % 2 == 1 else "report"
            log.warning("%s: Claude Haiku run missing integer seed (%r); assigning split 'test'", meta.get("name") or "<unknown>", seed)
            return "test"
        return "test"
    # E25, E46: other manual recordings go to test.
    if driver == "manual":
        return "test"

    # E42, T26 rule 1: SHA-256 over (class, family) stays stable across Python processes.
    if cls == "agent":
        # E118: scripted agent families split 50/50 into tune/report only (never fit).
        return "tune" if _family_bucket(cls, family) < AGENT_SPLIT_TUNE_BOUND else "report"
    return None  # E135: benign / ai-no-agent are split per class


def stratified_splits(
    metas: Sequence[Mapping[str, Any]],
    *,
    table: Mapping[str, str] | None = None,
) -> list[str]:
    """Split every recording; scripted benign/ai-no-agent families are stratified per class (E135).

    Fixed rules, including the prospective holdout (E150), apply first. Then, inside each
    class, families are sorted by ``(hash bucket, family)``: the first ``round(0.6 n)`` go to
    ``fit``, the next ``round(0.2 n)`` to ``tune``, the rest to ``report``. If that leaves
    ``report`` empty and n >= 3, the last fit family moves to ``report``. Deterministic and
    independent of input order. Why: see docs/RATIONALE.md (E135).

    E144: with ``table`` (key ``"<class>/<family>"``), a family in the table keeps its saved split.
    Why: the rank-based cut above moves every family ranked after a newly added family between
    fit/tune/report, which would silently change the evaluation of record. A stratified family
    missing from the table gets ``assign_split(meta)`` (a per-family hash that does not depend on
    other families) and one warning naming it. ``table=None`` leaves the behaviour unchanged.
    """
    out: list[str | None] = [_rule_split(m) for m in metas]
    families: dict[str, set[str]] = {}
    for meta, split in zip(metas, out):
        if split is None:
            families.setdefault(str(meta.get("class")).strip(), set()).add(str(meta.get("family") or ""))
    assigned: dict[tuple[str, str], str] = {}
    for cls, fams in families.items():
        ordered = sorted(fams, key=lambda f: (_family_bucket(cls, f), f))
        n = len(ordered)
        n_fit = round(0.6 * n)
        n_tune = round(0.2 * n)
        if n_fit + n_tune >= n and n >= 3:
            n_fit = n - n_tune - 1  # E135: keep at least one family in report
        for i, fam in enumerate(ordered):
            assigned[(cls, fam)] = "fit" if i < n_fit else "tune" if i < n_fit + n_tune else "report"
    if table is None:
        return [
            split if split is not None else assigned[(str(m.get("class")).strip(), str(m.get("family") or ""))]
            for m, split in zip(metas, out)
        ]
    warned: set[str] = set()
    result: list[str] = []
    for m, split in zip(metas, out):
        if split is not None:
            result.append(split)
            continue
        key = _table_key(str(m.get("class")).strip(), str(m.get("family") or ""))
        if key in table:
            result.append(table[key])
        else:
            if key not in warned:
                warned.add(key)
                log.warning("family %s is not in the split table; using its per-family hash split", key)
            result.append(assign_split(m))
    return result


def _table_key(cls: str, family: str) -> str:
    return f"{cls}/{family}"


def split_table(metas: Sequence[Mapping[str, Any]]) -> dict[str, str]:
    """E144: the split of every family that ``stratified_splits`` decides (benign, ai-no-agent scripted).

    Agent, human, Claude, Copilot, agy and probe runs are fixed by rules, so they are not in the table.
    """
    splits = stratified_splits(metas)
    table: dict[str, str] = {}
    for meta, split in zip(metas, splits):
        if _rule_split(meta) is None:
            table[_table_key(str(meta.get("class")).strip(), str(meta.get("family") or ""))] = split
    return table


def save_split_table(path: Path, table: Mapping[str, str]) -> None:
    """E144: write ``{"version": 1, "families": {...}}`` with sorted keys and a trailing newline."""
    data = {"version": 1, "families": dict(sorted(table.items()))}
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_split_table(path: Path) -> dict[str, str]:
    """E144: read a table written by ``save_split_table``."""
    data = json.loads(path.read_text(encoding="utf-8"))
    return {str(k): str(v) for k, v in data["families"].items()}


def is_idle(meta: Mapping[str, Any]) -> bool:
    """E144: true when the scenario script is ``idle.sh`` (long runs with ~no activity)."""
    scenario = meta.get("scenario")
    return isinstance(scenario, str) and scenario.rsplit("/", 1)[-1] == "idle.sh"


def _agent_group(result: RecordingResult) -> str:
    """Group agent runs by ``ai_agent`` header when set, falling back to ``family`` (E90)."""
    if result.ai_agent and result.ai_agent != "none":
        return result.ai_agent
    return result.family


def _is_detected(result: RecordingResult) -> bool:
    """Return True when the run has at least one ``agent_detected`` or ``taint_flow`` (T26 rule 3)."""
    return any(result.payloads_by_type.get(etype, 0) > 0 for etype in DETECTION_EVENT_TYPES)


def detection_rates(
    results: Sequence[RecordingResult],
    *,
    splits: Collection[str] | None = None,
) -> dict[str, DetectionRate]:
    """Compute per-agent detection rates and 95% Wilson intervals (T26 rule 3).

    When ``splits`` is ``None``, every non-excluded (not ``excluded``/``unlabelled``) agent
    recording is included; ``build_report`` passes ``splits`` per split (Finding B).
    """
    grouped: dict[str, list[RecordingResult]] = {}
    for res in results:
        if res.cls != "agent" or res.split in EXCLUDED_SPLITS:
            continue
        if splits is not None and res.split not in splits:
            continue
        grouped.setdefault(_agent_group(res), []).append(res)
        # E136: Claude is also reported per model (family claude-haiku / claude-sonnet); the
        # combined "claude" group above stays as the sum of the model lines.
        if res.ai_agent == "claude" and res.family in CLAUDE_MODEL_FAMILIES:
            grouped.setdefault(res.family, []).append(res)

    rates: dict[str, DetectionRate] = {}
    for group in sorted(grouped):
        runs = grouped[group]
        total = len(runs)
        detected = sum(1 for r in runs if _is_detected(r))
        ci_low, ci_high = wilson_interval(detected, total)
        rates[group] = DetectionRate(
            detected=detected,
            total=total,
            rate=detected / total,
            ci_low=ci_low,
            ci_high=ci_high,
        )
    return rates


def false_alarm_rate(
    results: Sequence[RecordingResult],
    *,
    splits: Collection[str] | None = None,
    exclude_idle: bool = False,
) -> FalseAlarmSummary:
    """Compute false alarms per host-hour on non-agent recordings (T26 rule 4).

    When ``splits`` is ``None``, every non-excluded (not ``excluded``/``unlabelled``) non-agent
    recording is included. ``exclude_idle`` (E144) drops idle runs: they add host-hours with ~no
    activity, which flatters the rate. With 0 alarms over ``H > 0`` hours, reports ``3 / H`` at 95%.
    """
    included = [
        r
        for r in results
        if r.cls != "agent"
        and r.split not in EXCLUDED_SPLITS
        and (splits is None or r.split in splits)
        and not (exclude_idle and r.idle)
    ]
    alarms = sum(
        sum(r.payloads_by_type.get(etype, 0) for etype in FALSE_ALARM_EVENT_TYPES)
        for r in included
    )
    host_hours = sum(r.duration_ns for r in included) / NS_PER_HOUR

    if host_hours <= 0.0:
        text = "0 in 0 h (no non-agent recordings)" if alarms == 0 else f"{alarms} in 0 h"
        return FalseAlarmSummary(
            alarms=alarms,
            host_hours=0.0,
            rate_per_hour=None,
            upper_bound_95=None,
            text=text,
        )

    if alarms == 0:
        upper = RULE_OF_THREE_NUMERATOR / host_hours
        return FalseAlarmSummary(
            alarms=0,
            host_hours=host_hours,
            rate_per_hour=0.0,
            upper_bound_95=upper,
            text=f"0 in {host_hours:g} h, below {upper:.3g} per hour at 95%",
        )

    rate = alarms / host_hours
    return FalseAlarmSummary(
        alarms=alarms,
        host_hours=host_hours,
        rate_per_hour=rate,
        upper_bound_95=None,
        text=f"{alarms} in {host_hours:g} h ({rate:.3g} per hour)",
    )


def delay_stats(
    results: Sequence[RecordingResult],
    *,
    splits: Collection[str] | None = None,
) -> DelayStats:
    """Compute median and max delay (seconds) from enrollment to first detection (T26 rule 5)."""
    detected_runs = [
        r
        for r in results
        if r.cls == "agent"
        and r.split not in EXCLUDED_SPLITS
        and (splits is None or r.split in splits)
        and (_is_detected(r) or r.first_detection_ns is not None)
    ]
    delays: list[float] = []
    for r in detected_runs:
        if r.enrolled_ns is None or r.first_detection_ns is None:
            continue
        raw_s = (r.first_detection_ns - r.enrolled_ns) / NS_PER_S
        if raw_s <= DELAY_CLAMP_FLOOR_S:
            log.warning(
                "%s: negative detection delay %.3f s (<= %.1f s)",
                r.name,
                raw_s,
                DELAY_CLAMP_FLOOR_S,
            )
            delays.append(raw_s)
        else:
            # Clamp tiny negative values caused by ms truncation in RFC 3339 occurred_at.
            delays.append(max(0.0, raw_s))
    if not delays:
        return DelayStats(count=0, median_s=None, max_s=None, detected_total=len(detected_runs))
    return DelayStats(
        count=len(delays),
        median_s=median(delays),
        max_s=max(delays),
        detected_total=len(detected_runs),
    )


def _matches_root_chain(
    payload: Mapping[str, Any],
    pipeline: Pipeline,
    agent_roots: set[ProcKey],
) -> bool:
    """True when ``payload``'s process_chain equals a live agent root's chain."""
    chain = payload.get("process_chain")
    for root in agent_roots:
        if pipeline.tree.get(root) is not None and pipeline.tree.chain(root, MAX_CHAIN_LENGTH) == chain:
            return True
    return False


def _attribute_feed_payload(
    payload: Mapping[str, Any],
    ev: Any,
    pipeline: Pipeline,
    scenario_by_pid: dict[int, ProcKey],
    agent_roots: set[ProcKey],
) -> bool:
    """True when a payload emitted during ``feed(ev)`` belongs to the scenario's agent tree."""
    if payload.get("event_type") == "agent_detected":
        return _matches_root_chain(payload, pipeline, agent_roots)

    key = scenario_by_pid.get(ev.pid)
    if key is not None and pipeline.tree.get(key) is not None and pipeline.root_of(key) is not None:
        return True

    if payload.get("event_type") == "taint_flow":
        # Taint can also fire for a tree whose root matches; fall back to root-chain prefix.
        chain = payload.get("process_chain") or []
        for root in agent_roots:
            if pipeline.tree.get(root) is not None:
                root_chain = pipeline.tree.chain(root, MAX_CHAIN_LENGTH)
                if chain[: len(root_chain)] == root_chain:
                    return True
    return False


def _recording_duration_ns(meta: Mapping[str, Any], events: Sequence[Any]) -> int:
    """Duration in ns from meta ``started_at``/``ended_at`` (review 4), falling back to events."""
    started_raw = meta.get("started_at") or meta.get("started")
    ended_raw = meta.get("ended_at") or meta.get("ended")
    if isinstance(started_raw, str) and started_raw and isinstance(ended_raw, str) and ended_raw:
        try:
            return max(0, iso_to_ns(ended_raw) - iso_to_ns(started_raw))
        except ValueError:
            log.warning("invalid started/ended timestamps in meta; falling back to event span")
    return events[-1].ts_ns - events[0].ts_ns if len(events) >= 2 else 0


def _agent_loop_window_ns(config_dir: Path | None) -> int:
    """E162: agent-loop window length in ns from the config being scored (not hardcoded)."""
    path = None if config_dir is None else Path(config_dir) / "agent_loop.toml"
    return round(load_agent_loop_config(path).window_s * NS_PER_S)


def evaluate_recording(
    ndjson_path: Path,
    meta: Mapping[str, Any],
    *,
    uid_map: Mapping[str, int],
    config_dir: Path | None = None,
) -> RecordingResult:
    """Replay one recording through ``Pipeline`` and collect evaluation metrics (T26 rule 2).

    "Belongs to the agent": when ``run_id`` and ``uid`` are present, ``find_scenario_root``
    locates the scenario's root process and ``scenario_procs``/``scenario_by_pid`` track it and
    its descendants (popping PIDs on unrelated forks to handle PID reuse). ``agent_roots`` tracks
    the enrolled pipeline roots of those processes; only payloads attributed to those roots or
    processes are counted for the agent run.
    """
    events = replay(ndjson_path)
    duration_ns = _recording_duration_ns(meta, events)

    cls = str(meta.get("class") or "")
    family = str(meta.get("family") or "")
    name = str(meta.get("name") or ndjson_path.stem)
    ai_agent_raw = meta.get("ai_agent")
    ai_agent = str(ai_agent_raw) if isinstance(ai_agent_raw, str) else None
    split = assign_split(meta)

    run_id = meta.get("run_id")
    user = meta.get("user")
    uid = uid_map.get(user) if isinstance(user, str) else None
    has_run_id = isinstance(run_id, str) and bool(run_id) and uid is not None
    scenario_root = find_scenario_root(events, run_id, uid) if has_run_id else None
    if cls == "agent" and has_run_id and scenario_root is None:
        log.warning(
            "%s: scenario root not found for run_id=%s uid=%s; agent detections will be dropped",
            name,
            run_id,
            uid,
        )

    pipeline = Pipeline(
        agent_id=REPLAY_AGENT_ID,
        policy_version=lambda: REPLAY_POLICY_VERSION,
        config_dir=config_dir,
        detectors=None,  # E110: use live root lookup when detector state follows a merge.
    )

    scenario_procs: set[ProcKey] = set()
    scenario_by_pid: dict[int, ProcKey] = {}
    agent_roots: set[ProcKey] = set()
    enrolled_ns: int | None = None
    first_detection_ns: int | None = None
    payloads_by_type: dict[str, int] = {}

    def _record_payload(payload: Mapping[str, Any]) -> None:
        nonlocal first_detection_ns
        etype = str(payload["event_type"])
        payloads_by_type[etype] = payloads_by_type.get(etype, 0) + 1
        if etype in DETECTION_EVENT_TYPES and first_detection_ns is None:
            first_detection_ns = iso_to_ns(str(payload["occurred_at"]))

    def _refresh_agent_roots(ts_ns: int) -> None:
        nonlocal agent_roots, enrolled_ns
        roots = {
            r
            for k in scenario_procs
            if (r := pipeline.root_of(k)) is not None
        }
        if roots:
            agent_roots = roots
            if enrolled_ns is None:
                enrolled_ns = ts_ns

    # Measure wall time of the Pipeline replay (ticks + feeds) for throughput (T26 rule 6).
    t0 = time.perf_counter()
    next_tick_ns: int | None = None

    for ev in events:
        if next_tick_ns is None:
            next_tick_ns = ev.ts_ns + TICK_INTERVAL_NS
        while ev.ts_ns >= next_tick_ns:
            for payload in pipeline.tick(next_tick_ns):
                if cls != "agent" or (not has_run_id) or (
                    scenario_root is not None and _matches_root_chain(payload, pipeline, agent_roots)
                ):
                    _record_payload(payload)
                elif payload.get("event_type") in DETECTION_EVENT_TYPES:
                    log.warning("%s: dropped unattributed tick %s detection", name, payload["event_type"])
            next_tick_ns += TICK_INTERVAL_NS

        prev_enrolled = pipeline.stats.enrolled_roots
        feed_payloads = pipeline.feed(ev)

        if scenario_root is not None:
            added_to_scenario = False
            if scenario_root not in scenario_procs and pipeline.tree.get(scenario_root) is not None:
                scenario_procs.add(scenario_root)
                scenario_by_pid[scenario_root.pid] = scenario_root
                for desc in pipeline.tree.descendants(scenario_root):
                    scenario_procs.add(desc.key)
                    scenario_by_pid[desc.key.pid] = desc.key
                added_to_scenario = True

            if isinstance(ev, Fork) and not ev.is_thread:
                child_node = pipeline.tree.get(ev.child)
                if child_node is not None and child_node.parent in scenario_procs:
                    scenario_procs.add(child_node.key)
                    scenario_by_pid[child_node.key.pid] = child_node.key
                    added_to_scenario = True
                else:
                    # Drop stale PID mapping if an outside process reused the PID.
                    scenario_by_pid.pop(ev.child_pid, None)

            if added_to_scenario or pipeline.stats.enrolled_roots != prev_enrolled:
                _refresh_agent_roots(ev.ts_ns)

        for payload in feed_payloads:
            if cls != "agent" or not has_run_id:
                _record_payload(payload)
            elif scenario_root is not None and _attribute_feed_payload(
                payload, ev, pipeline, scenario_by_pid, agent_roots
            ):
                _record_payload(payload)
            elif payload.get("event_type") in DETECTION_EVENT_TYPES:
                log.warning("%s: dropped unattributed feed %s detection", name, payload["event_type"])

    if events:
        # E162: replay closes the window the live sensor would close after the last event.
        # One agent-loop window (from the scored config), ticked at the normal interval; no more.
        last_ns = events[-1].ts_ns
        tail_ns = _agent_loop_window_ns(config_dir)
        tail_ticks = [last_ns]
        tail_ticks.extend(last_ns + step for step in range(TICK_INTERVAL_NS, tail_ns, TICK_INTERVAL_NS))
        tail_ticks.append(last_ns + tail_ns)
        for tick_ns in tail_ticks:
            for payload in pipeline.tick(tick_ns):
                if cls != "agent" or (not has_run_id) or (
                    scenario_root is not None and _matches_root_chain(payload, pipeline, agent_roots)
                ):
                    _record_payload(payload)
                elif payload.get("event_type") in DETECTION_EVENT_TYPES:
                    log.warning("%s: dropped unattributed tick %s detection", name, payload["event_type"])

    wall_s = max(time.perf_counter() - t0, 1e-9)
    return RecordingResult(
        name=name,
        cls=cls,
        family=family,
        split=split,
        events=pipeline.stats.events,
        duration_ns=duration_ns,
        wall_s=wall_s,
        payloads_by_type=payloads_by_type,
        enrolled_ns=enrolled_ns,
        first_detection_ns=first_detection_ns,
        ai_agent=ai_agent,
        idle=is_idle(meta),
    )


def evaluate_directory(
    recordings_dir: Path,
    *,
    config_dir: Path | None = None,
    split_table: Mapping[str, str] | None = None,
) -> list[RecordingResult]:
    """Replay every ``*.ndjson`` recording with a ``*.meta.json`` sidecar in ``recordings_dir``."""
    uid_map: dict[str, int] = load_schema()["uid"]
    paths: list[Path] = []
    metas: list[dict[str, Any]] = []
    for ndjson_path in sorted(recordings_dir.glob("*.ndjson")):
        meta_path = ndjson_path.with_suffix(".meta.json")
        if not meta_path.is_file():
            log.warning("skipping %s: missing %s", ndjson_path.name, meta_path.name)
            continue
        paths.append(ndjson_path)
        metas.append(json.loads(meta_path.read_text(encoding="utf-8")))
    # E135: the per-class split needs every family of a class at once, so it is decided here.
    splits = stratified_splits(metas, table=split_table)  # E144: optional frozen table
    return [
        replace(
            evaluate_recording(path, meta, uid_map=uid_map, config_dir=config_dir),
            split=split,
        )
        for path, meta, split in zip(paths, metas, splits)
    ]


def _peak_rss_kb() -> int:
    """Peak resident set size of this process in KiB (Linux ``getrusage(2)`` reports KiB)."""
    ru_maxrss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # Linux reports KiB; Darwin reports bytes.
    return ru_maxrss // 1024 if sys.platform == "darwin" else ru_maxrss


def _fa_dict(summary: FalseAlarmSummary) -> dict[str, Any]:
    return {
        "alarms": summary.alarms,
        "host_hours": summary.host_hours,
        "rate_per_hour": summary.rate_per_hour,
        "upper_bound_95": summary.upper_bound_95,
        "text": summary.text,
    }


def _rates_dict(rates: Mapping[str, DetectionRate]) -> dict[str, dict[str, Any]]:
    return {
        family: {
            "detected": entry.detected,
            "total": entry.total,
            "rate": entry.rate,
            "ci_low": entry.ci_low,
            "ci_high": entry.ci_high,
        }
        for family, entry in rates.items()
    }


def _delay_dict(delay: DelayStats) -> dict[str, Any]:
    return {
        "count": delay.count,
        "detected_total": delay.detected_total,
        "median_s": delay.median_s,
        "max_s": delay.max_s,
    }


def build_report(results: Sequence[RecordingResult]) -> dict[str, Any]:
    """Aggregate replay results into the JSON-serialisable evaluation report (T26 rules 1-7)."""
    splits: dict[str, list[str]] = {}
    for res in results:
        splits.setdefault(res.split, []).append(res.name)
    ordered_splits = {
        k: sorted(splits[k])
        for k in (*SPLIT_ORDER, *(s for s in sorted(splits) if s not in SPLIT_ORDER))
        if k in splits
    }

    # E120 / T26 fix round 2 (Finding B): headline detection uses the report split only;
    # tune (not a headline) and test (E46, E128, never tuned on) are reported separately.
    # E150: score prospective runs separately from the headline.
    scored_splits = ("report", "tune", "test", "prospective")
    detection_by_split = {
        split_name: _rates_dict(detection_rates(results, splits=(split_name,)))
        for split_name in scored_splits
    }

    # E120 (E90 literal): headline false-alarm rate counts only the report split;
    # fit, tune, and test (hand) are reported on separate lines.
    headline_fa = false_alarm_rate(results, splits=("report",))
    fa_by_split = {
        split_name: _fa_dict(false_alarm_rate(results, splits=(split_name,)))
        for split_name in ("report", "fit", "tune", "test", "prospective")
    }
    # E121 / T26 fix round 2 (Finding A): exclude both probe and unlabelled runs from inventory.
    local_model_count = sum(
        r.payloads_by_type.get("local_model", 0)
        for r in results
        if r.cls != "agent" and r.split not in EXCLUDED_SPLITS
    )

    # E120 / T26 fix round 2 (Finding B): headline delay uses the report split only;
    # tune and test delays are reported separately.
    delay_by_split = {
        split_name: _delay_dict(delay_stats(results, splits=(split_name,)))
        for split_name in scored_splits
    }
    total_events = sum(r.events for r in results)
    total_wall_s = sum(r.wall_s for r in results)
    events_per_s = total_events / total_wall_s if total_wall_s > 0 else 0.0

    # E135: families per split per class with run counts, so judges can see what each split holds.
    families: dict[str, dict[str, dict[str, int]]] = {}
    for res in results:
        fam = families.setdefault(res.split, {}).setdefault(res.cls, {})
        fam[res.family] = fam.get(res.family, 0) + 1

    return {
        "splits": ordered_splits,
        "families": {k: families[k] for k in ordered_splits},
        "detection": detection_by_split["report"],
        "detection_by_split": detection_by_split,
        "false_alarms": _fa_dict(headline_fa),
        "false_alarms_by_split": fa_by_split,
        # E144: same report-split rate without idle runs (they flatter false alarms per host-hour).
        "false_alarms_excluding_idle": _fa_dict(false_alarm_rate(results, splits=("report",), exclude_idle=True)),
        "inventory": {"local_model": local_model_count},
        "delay": delay_by_split["report"],
        "delay_by_split": delay_by_split,
        "cost": {
            "events": total_events,
            "wall_s": total_wall_s,
            "events_per_s": events_per_s,
            "peak_rss_kb": _peak_rss_kb(),
        },
    }


def _format_rate_summary(entry: Mapping[str, Any]) -> str:
    return (
        f"{entry['detected']}/{entry['total']} ({entry['rate'] * 100:.1f}%, "
        f"95% Wilson CI [{entry['ci_low'] * 100:.1f}%, {entry['ci_high'] * 100:.1f}%])"
    )


def _format_delay_line(label: str, delay: Mapping[str, Any]) -> str:
    detected_total = delay.get("detected_total", delay["count"])
    if delay["count"] == 0:
        if detected_total > 0:
            return f"{label} (0 of {detected_total} detected): none enrolled"
        return f"{label}: none"
    return (
        f"{label} ({delay['count']} of {detected_total} detected): "
        f"median {delay['median_s']:.2f} s, max {delay['max_s']:.2f} s"
    )


def format_report(data: Mapping[str, Any]) -> str:
    """Format the evaluation report as human-readable text tables (T26 rules 1, 4, 6, 7)."""
    lines: list[str] = []

    lines.append("Splits:")
    splits: Mapping[str, list[str]] = data["splits"]
    if not splits:
        lines.append("  (none)")
    for split_name, names in splits.items():
        lines.append(f"  {split_name} ({len(names)}): {', '.join(names)}")
    # E135: one line per (split, class) naming every family with its run count.
    for split_name, classes in data.get("families", {}).items():
        for cls_name in sorted(classes):
            fams = ", ".join(f"{f} ({n})" for f, n in sorted(classes[cls_name].items()))
            lines.append(f"  {split_name} / {cls_name}: {fams}")
    # T26 fix round 2 (Finding A): call out unlabelled recordings excluded from all counts.
    if unlabelled := splits.get("unlabelled"):
        lines.append(f"Unlabelled (excluded): {', '.join(unlabelled)}")

    lines.append("")
    # E120 / T26 fix round 2 (Finding B): headline table shows the report split only.
    lines.append("Detection, report split (headline, 95% Wilson CI):")
    detection: Mapping[str, Mapping[str, Any]] = data["detection"]
    if not detection:
        lines.append("  (no report-split agent recordings)")
    else:
        lines.append(f"  {'Agent':<16} {'Detected':<10} {'Rate':<8} {'95% Wilson CI'}")
        for family, entry in detection.items():
            count_str = f"{entry['detected']}/{entry['total']}"
            rate_str = f"{entry['rate'] * 100:.1f}%"
            ci_str = f"[{entry['ci_low'] * 100:.1f}%, {entry['ci_high'] * 100:.1f}%]"
            lines.append(f"  {family:<16} {count_str:<10} {rate_str:<8} {ci_str}")

    detection_by_split = data.get("detection_by_split", {})
    # E118 / T26 fix round 2 (Finding B): tune split detection is shown separately, never as headline.
    for group, entry in detection_by_split.get("tune", {}).items():
        lines.append(f"  tune split (not a headline) - {group}: {_format_rate_summary(entry)}")
    # E46, E128 / T26 fix round 2 (Finding B): test split (hand + Copilot) on separate labelled lines.
    for group, entry in detection_by_split.get("test", {}).items():
        if group == "copilot":
            lines.append(f"  test split - Copilot CLI (never tuned on): {_format_rate_summary(entry)}")
        else:
            lines.append(f"  test split (never tuned on) - {group}: {_format_rate_summary(entry)}")

    # E150: show held-out results on their own lines.
    for group, entry in detection_by_split.get("prospective", {}).items():
        lines.append(f"  prospective split - {group}: {_format_rate_summary(entry)}")

    lines.append("")
    fa = data["false_alarms"]
    lines.append(f"False alarms (report): {fa['text']}")
    if "false_alarms_excluding_idle" in data:  # E144
        lines.append(f"False alarms (report, excluding idle): {data['false_alarms_excluding_idle']['text']}")
    lines.append("  rule: counts agent_detected, taint_flow, canary_touch only (E121)")
    for split_name in ("fit", "tune"):
        split_fa = data["false_alarms_by_split"][split_name]
        lines.append(f"  {split_name}: {split_fa['text']}")
    hand_fa = data["false_alarms_by_split"]["test"]
    lines.append(f"  test (never tuned on): {hand_fa['text']}")
    prospective_fa = data["false_alarms_by_split"].get("prospective")
    if prospective_fa is not None:
        lines.append(f"  prospective: {prospective_fa['text']}")
    inventory = data.get("inventory", {})
    lines.append(f"  inventory (local_model, not an alarm): {inventory.get('local_model', 0)}")

    lines.append("")
    # E120 / T26 fix round 2 (Finding B): headline delay uses the report split only.
    lines.append(_format_delay_line("Delay from enrollment", data["delay"]))
    delay_by_split = data.get("delay_by_split", {})
    tune_delay = delay_by_split.get("tune")
    if tune_delay and (tune_delay.get("detected_total", 0) > 0 or tune_delay["count"] > 0):
        lines.append(_format_delay_line("  Delay, tune split (not a headline)", tune_delay))
    test_delay = delay_by_split.get("test")
    if test_delay and (test_delay.get("detected_total", 0) > 0 or test_delay["count"] > 0):
        lines.append(_format_delay_line("  Delay, test split (never tuned on)", test_delay))
    prospective_delay = delay_by_split.get("prospective")
    if prospective_delay and (prospective_delay.get("detected_total", 0) > 0 or prospective_delay["count"] > 0):
        lines.append(_format_delay_line("  Delay, prospective split", prospective_delay))

    cost = data["cost"]
    lines.append(
        f"Replay speed & peak process RSS: {cost['events']} events in {cost['wall_s']:.3f} s "
        f"({cost['events_per_s']:.0f} events/s), peak RSS {cost['peak_rss_kb']} KiB"
    )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for ``python -m tools.evaluate``."""
    parser = argparse.ArgumentParser(
        prog="tools.evaluate",
        description="Replay labelled Tracee recordings through Pipeline and report metrics.",
    )
    parser.add_argument(
        "--recordings",
        type=Path,
        default=RECORDINGS_DIR,
        help=f"directory of *.ndjson and *.meta.json files (default: {RECORDINGS_DIR})",
    )
    parser.add_argument(
        "--config-dir",
        type=Path,
        default=None,
        help="optional config directory passed to Pipeline and default_detectors",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="emit the evaluation report as JSON",
    )
    parser.add_argument("--split-table", type=Path, default=None, help="E144: load a saved split table and use it")
    parser.add_argument("--save-split-table", type=Path, default=None, help="E144: write the split table this run used")
    args = parser.parse_args(argv)

    if not args.recordings.is_dir():
        print(f"error: recordings directory not found: {args.recordings}", file=sys.stderr)
        return 2

    table = load_split_table(args.split_table) if args.split_table else None
    if args.save_split_table:
        # E144: the table this run used = the loaded one, plus hash splits for families it lacked.
        metas = [
            json.loads(p.with_suffix(".meta.json").read_text(encoding="utf-8"))
            for p in sorted(args.recordings.glob("*.ndjson"))
            if p.with_suffix(".meta.json").is_file()
        ]
        used_splits = stratified_splits(metas, table=table)
        # E144: keep every loaded family and append assignments for new families.
        used_table = dict(table or {})
        for meta, split in zip(metas, used_splits):
            if _rule_split(meta) is None:
                key = _table_key(str(meta.get("class")).strip(), str(meta.get("family") or ""))
                used_table.setdefault(key, split)
        save_split_table(args.save_split_table, used_table)
    results = evaluate_directory(args.recordings, config_dir=args.config_dir, split_table=table)
    report_data = build_report(results)
    if args.as_json:
        print(json.dumps(report_data, indent=2))
    else:
        print(format_report(report_data))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
