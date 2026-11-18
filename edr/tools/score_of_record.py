"""Score frozen sensor configs on prospective recordings.

Use one evaluator for the E153 configs and the E157 and E161 variants so
held-out scores share the same endpoints and timing rules. Print only
aggregates. The round-2 review found that desktop packs with a null split
were silently skipped and empty input could produce a shipping verdict.
Directory membership holds out the private packs, and the public cohort
must contain prospective Codex runs before a verdict can be issued.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, replace
import hashlib
import json
import logging
from pathlib import Path
import re
import sys
import tomllib
from typing import Any, Literal

from sentinel_edr.events import AnyEvent, Connect, Exec, Exit, Fork, ProcKey
from sentinel_edr.reader import replay
from sentinel_edr.stats import wilson_interval
from tools import evaluate
from tools.fakeai import load_domains
from tools.scenarios import find_scenario_root, load_schema

Label = bool | Literal["per-run"]

# E150: the metadata label selects the public held-out split.
PROSPECTIVE = "prospective"
# E26 and E31: the fake AI service uses HTTPS.
FAKE_AI_PORT = 443
# The E156 TOML mirror lives in the sensor config directory (T63).
LABEL_FILE = "ai_loop.toml"
# T63 round 2 config names and E157's minimum Codex detection fraction.
VARIANT_NAMES = frozenset({"m0", "m2-b25y", "m1-b25y-blind", "m2-joint", "m1-joint-blind", "e158"})
CODEX_GATE_DETECTED = 24
CODEX_GATE_TOTAL = 30
DEFAULT_CONFIG = Path(__file__).resolve().parents[1] / "config"


@dataclass(frozen=True)
class Run:
    """Inputs selected once and shared by all frozen replays."""

    path: Path
    meta: dict[str, Any]
    group: str
    broad_positive: bool


def _hashes(directory: Path) -> dict[str, str]:
    return {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in directory.iterdir()
        if path.is_file()
    }


def _read_manifest(path: Path) -> dict[str, Any]:
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or not manifest:
        raise ValueError("Invalid frozen hash manifest")
    return manifest


def _validate_hashes(hashes: Mapping[str, Any]) -> dict[str, str]:
    # SHA-256 is encoded as 64 hexadecimal digits in the T63 manifest.
    if not hashes or any(
        not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value)
        for value in hashes.values()
    ):
        raise ValueError("Invalid frozen hash manifest")
    return {name: value.lower() for name, value in hashes.items()}


def load_frozen_hashes(path: Path) -> dict[str, str]:
    """Read the flat filename-to-SHA256 manifest."""
    try:
        return _validate_hashes(_read_manifest(path))
    except (OSError, ValueError):
        raise ValueError("Could not load frozen hashes") from None


def check_frozen(config_dir: Path, hashes: Mapping[str, str]) -> None:
    """Verify the entire config directory before opening any recording."""
    try:
        if _hashes(config_dir) == _validate_hashes(hashes):
            return
    except (OSError, ValueError):
        pass
    raise SystemExit("Frozen config verification failed")


def load_ai_loop(path: Path) -> dict[str, Label]:
    """Load the scenario labels from the E156 TOML mirror."""
    try:
        labels = tomllib.loads(path.read_text(encoding="utf-8"))["scenarios"]
        if isinstance(labels, dict) and all(
            isinstance(label, bool) or label == "per-run" for label in labels.values()
        ):
            return labels
    except (OSError, ValueError, KeyError):
        pass
    raise ValueError("Could not load AI loop labels")


def ai_loop_for(
    meta: Mapping[str, Any],
    events_or_counts: Sequence[AnyEvent],
    *,
    labels: Mapping[str, Label] | None = None,
    addresses: Collection[str] | None = None,
) -> bool:
    """Apply E156 using a scenario label or the run's own process events."""
    if labels is None:
        labels = load_ai_loop(DEFAULT_CONFIG / LABEL_FILE)
    label = labels.get(meta.get("scenario"), False)
    if label != "per-run":
        return label is True

    uid = meta.get("uid")
    run_id = meta.get("run_id")
    if not isinstance(uid, int) or not isinstance(run_id, str) or not run_id:
        return False
    root = find_scenario_root(events_or_counts, run_id, uid)
    if root is None:
        return False
    if addresses is None:
        addresses = set(load_domains(DEFAULT_CONFIG / "ai_domains.toml").values())

    # Fork and exit track membership through PID reuse. E156 requires the
    # connect -> descendant exec -> connect sequence inside this tree.
    members: dict[int, ProcKey] = {}
    connected = acted = False
    for event in events_or_counts:
        if isinstance(event, Exec) and ProcKey(event.pid, event.thread_start_ns) == root:
            members[root.pid] = root
        if isinstance(event, Fork) and not event.is_thread:
            if event.parent_pid in members:
                members[event.child_pid] = event.child
            else:
                members.pop(event.child_pid, None)
        if event.pid not in members:
            continue
        if isinstance(event, Exit) and event.process_exit:
            members.pop(event.pid, None)
        elif isinstance(event, Exec) and members[event.pid] != root and connected:
            acted = True
        elif isinstance(event, Connect) and event.addr in addresses and event.port == FAKE_AI_PORT:
            if acted:
                return True
            connected = True
    return False


def rule_of_three(hours: float) -> float:
    """Return the evaluator's 95% upper bound for zero alarms in positive exposure."""
    return evaluate.RULE_OF_THREE_NUMERATOR / hours


def ship_verdict(primary_neg_alarms: int, fallback_neg_alarms: int) -> tuple[str, str]:
    """Apply E153 to strict prospective false alarms."""
    if not primary_neg_alarms:
        return "primary", "E153 verdict: primary ships with zero strict false alarms."
    if fallback_neg_alarms:
        return "fallback", "E153 verdict: fallback ships. Both configs had strict false alarms."
    return "fallback", "E153 verdict: fallback ships because primary had strict false alarms."


def _group(meta: Mapping[str, Any], private: bool) -> str:
    # T63 display groups, E150/E155 cohorts and the T61 localai-aider family.
    if private:
        return "Ubuntu private"
    if meta["class"] == "agent":
        family = meta.get("family")
        agent = meta.get("ai_agent")
        if family == "claude-haiku" or (agent == "claude" and meta.get("model") == "haiku"):
            return "Haiku"
        if family == "codex" or agent == "codex":
            return "Codex"
        if family == "localai-aider" or agent == "aider":
            return "local-AI aider"
        return "Other agents"
    seed = meta.get("seed")
    if isinstance(seed, int):
        if 32001 <= seed <= 32999:
            return "T58"
        if 33001 <= seed <= 33999:
            return "T60"
        # T63 round 2 reserves 35xxx seeds for the T65 benign cohort.
        if meta["class"] == "benign" and 35001 <= seed <= 35999:
            return "T65 VS Code"
    return "Other public negatives"


def _select_runs(
    directory: Path, *, private: bool, labels: Mapping[str, Label],
    addresses: Collection[str], uid_map: Mapping[str, int],
) -> list[Run]:
    if not directory.is_dir():
        raise ValueError("Recording directory unavailable")
    runs = []
    for path in sorted(directory.glob("*.ndjson")):
        sidecar = path.with_suffix(".meta.json")
        if not sidecar.is_file():
            continue
        meta = json.loads(sidecar.read_text(encoding="utf-8"))
        split = meta.get("split")
        if private:
            if split in ("fit", "tune", "report", "test"):
                raise ValueError("Private recording has a conflicting split")
        elif split != PROSPECTIVE:
            continue
        if meta.get("class") not in evaluate.VALID_CLASSES:
            raise ValueError("Invalid held-out recording class")
        broad_positive = False
        if meta["class"] == "ai-no-agent":
            if "uid" not in meta:
                meta["uid"] = uid_map.get(meta.get("user"))
            events = replay(path) if labels.get(meta.get("scenario")) == "per-run" else ()
            broad_positive = ai_loop_for(meta, events, labels=labels, addresses=addresses)
        runs.append(Run(path, meta, _group(meta, private), broad_positive))
    return runs


def _detection_cell(detected: int, total: int) -> str:
    low, high = wilson_interval(detected, total)
    return f"{detected}/{total} ({low:.1%} to {high:.1%})"


def _table(
    results: Sequence[tuple[Run, evaluate.RecordingResult]], *, broad: bool,
) -> list[str]:
    positives: dict[str, list[evaluate.RecordingResult]] = defaultdict(list)
    negatives: dict[str, list[evaluate.RecordingResult]] = defaultdict(list)
    for run, result in results:
        if result.cls == "agent":
            positives[run.group].append(result)
        elif broad and run.broad_positive:
            positives["AI loops"].append(replace(result, cls="agent"))
        else:
            negatives[run.group].append(result)

    lines = ["Positive group | agent_detected | combined | combined delay from enrollment"]
    lines.append("Detection intervals are Wilson 95%.")
    for group, rows in sorted(positives.items()):
        agent_only = sum(row.payloads_by_type.get("agent_detected", 0) > 0 for row in rows)
        combined = sum(
            any(row.payloads_by_type.get(kind, 0) > 0 for kind in evaluate.DETECTION_EVENT_TYPES)
            for row in rows
        )
        delay = evaluate.delay_stats(rows)
        timing = "unavailable"
        if delay.median_s is not None and delay.max_s is not None:
            timing = f"median {delay.median_s:g} s, max {delay.max_s:g} s"
        lines.append(
            f"{group} | {_detection_cell(agent_only, len(rows))} | "
            f"{_detection_cell(combined, len(rows))} | {timing} "
            f"({delay.count}/{delay.detected_total} timed)"
        )

    lines.append("Negative group | alarms | exposure | rate | rule-of-three 95% upper bound")
    for group, rows in sorted(negatives.items()):
        metric = evaluate.false_alarm_rate(rows)
        rate = "unavailable" if metric.rate_per_hour is None else f"{metric.rate_per_hour:.3g}/h"
        bound = "unavailable"
        if metric.upper_bound_95 is not None:
            bound = f"{metric.upper_bound_95:.3g}/h"
        lines.append(f"{group} | {metric.alarms} | {metric.host_hours:g} host-hours | {rate} | {bound}")
    return lines


def _group_lines(results: Sequence[tuple[Run, evaluate.RecordingResult]]) -> list[str]:
    durations: dict[str, list[int]] = defaultdict(list)
    for run, result in results:
        durations[run.group].append(result.duration_ns)
    return [
        f"{group}: {len(values)} {'run' if len(values) == 1 else 'runs'}, "
        f"{sum(values) / evaluate.NS_PER_HOUR:g} host-hours"
        for group, values in sorted(durations.items())
    ]


def _alarming_runs(results: Sequence[tuple[Run, evaluate.RecordingResult]]) -> set[Path]:
    return {
        run.path
        for run, result in results
        if run.meta["class"] in ("benign", "ai-no-agent")
        and any(result.payloads_by_type.get(kind, 0) > 0 for kind in evaluate.FALSE_ALARM_EVENT_TYPES)
    }


def _behaviour_gate(
    scores: Mapping[str, Sequence[tuple[Run, evaluate.RecordingResult]]],
    m2: str,
    m1: str,
) -> str | None:
    """Return the reason the E157 gate is off, or None when it passes."""
    if any(name not in scores for name in ("m0", m2, m1)):
        return "missing gate variants"
    added = len(_alarming_runs(scores[m2]) - _alarming_runs(scores["m0"]))
    if added:
        return f"M2 added {added} negative {'alarm' if added == 1 else 'alarms'}"

    codex = [result for run, result in scores[m1] if run.group == "Codex"]
    # E163: the vendor-blind Codex gate counts only agent_detected events.
    detected = sum(
        result.payloads_by_type.get("agent_detected", 0) > 0
        for result in codex
    )
    # Apply the E157 fraction without rounding when the cohort differs from 30.
    if detected * CODEX_GATE_TOTAL < len(codex) * CODEX_GATE_DETECTED:
        return f"vendor-blind M1 detected {detected}/{len(codex)} Codex runs, below 24/30"
    return None


def _variant_verdicts(
    scores: Mapping[str, Sequence[tuple[Run, evaluate.RecordingResult]]],
) -> list[str]:
    lines = []
    b25y = _behaviour_gate(scores, "m2-b25y", "m1-b25y-blind")
    if "m2-b25y" in scores or "m1-b25y-blind" in scores:
        lines.append("E157 verdict: B25y: " + ("on" if b25y is None else f"off ({b25y})"))
    if "m2-joint" in scores or "m1-joint-blind" in scores:
        joint = "B25y failed" if b25y is not None else _behaviour_gate(
            scores, "m2-joint", "m1-joint-blind",
        )
        lines.append("E161 verdict: WorkspaceJoint: " + ("on" if joint is None else f"off ({joint})"))
    return lines


class ScoreParser(argparse.ArgumentParser):
    """Keep malformed arguments out of CLI diagnostics."""

    def error(self, message: str) -> None:
        self.exit(2, "Invalid scoring arguments. See --help.\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = ScoreParser(description=__doc__)
    for option in ("recordings", "private", "primary", "fallback", "frozen-hashes"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    parser.add_argument("--variant", action="append", default=[], metavar="NAME=CFGDIR")
    args = parser.parse_args(argv)

    # Replay and metric warnings can contain recording identifiers. Disable
    # them through the whole scoring call, and restore the caller's setting.
    previous_logging = logging.root.manager.disable
    logging.disable(sys.maxsize)
    stage = "frozen config verification"
    try:
        configs = {"primary": args.primary, "fallback": args.fallback}
        variants: dict[str, Path] = {}
        for variant in args.variant:
            name, separator, directory = variant.partition("=")
            if not separator or not directory or name not in VARIANT_NAMES or name in variants:
                raise ValueError("Invalid variant")
            variants[name] = Path(directory)
        configs.update(variants)

        manifest = _read_manifest(args.frozen_hashes)
        # A keyed manifest can cover multiple invocations with different variants.
        distinct = all(isinstance(value, dict) for value in manifest.values())
        for name, config in configs.items():
            check_frozen(config, manifest[name] if distinct else manifest)

        stage = "ground-truth label verification"
        labels = load_ai_loop(args.primary / LABEL_FILE)
        if labels != load_ai_loop(args.fallback / LABEL_FILE):
            raise ValueError("Label mismatch")
        addresses = set(load_domains(args.primary / "ai_domains.toml").values())
        if addresses != set(load_domains(args.fallback / "ai_domains.toml").values()):
            raise ValueError("Fake endpoint mismatch")
        uid_map = load_schema()["uid"]

        stage = "prospective run selection"
        runs = _select_runs(
            args.recordings, private=False, labels=labels, addresses=addresses, uid_map=uid_map,
        )
        if not runs:
            raise ValueError("No prospective runs")
        if not any(run.group == "Codex" for run in runs):
            raise ValueError("No prospective Codex runs")
        runs.extend(_select_runs(
            args.private, private=True, labels=labels, addresses=addresses, uid_map=uid_map,
        ))

        stage = "prospective scoring"
        scores = {
            name: [(run, replace(evaluate.evaluate_recording(
                run.path, run.meta, uid_map=uid_map, config_dir=config,
            ), split=PROSPECTIVE)) for run in runs]
            for name, config in configs.items()
        }
        alarms = {
            name: evaluate.false_alarm_rate([result for _, result in rows]).alarms
            for name, rows in scores.items()
            if name not in variants
        }
        lines = _group_lines(scores["primary"])
        lines.append("Strict prospective results")
        for name, rows in scores.items():
            lines.extend([name, *_table(rows, broad=False)])
        lines.append(ship_verdict(alarms["primary"], alarms["fallback"])[1])
        lines.append("Broad prospective results (E156, adopted after the T58 smoke runs fired)")
        for name, rows in scores.items():
            lines.extend([name, *_table(rows, broad=True)])
        lines.extend(_variant_verdicts(scores))
    except (Exception, SystemExit):
        print(f"Score of record failed during {stage}.", file=sys.stderr)
        return 1
    finally:
        logging.disable(previous_logging)
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
