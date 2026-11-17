"""Command-line entry point for Sentinel EDR (``python -m sentinel_edr``).

What: implements the ``replay`` subcommand (T20) for offline summary output and
the ``run`` subcommand (T22) for running the live/replay sensor loop.

Why it is built this way:
- Keeps ``Pipeline`` and ``runner.run`` free of CLI/signal/stream-opening wiring so
  tests can drive both directly with fake clocks and in-memory sources.
- Uses subcommands so ``replay`` and ``run`` share one entry point without changing
  existing ``replay`` behaviour; ``run --source replay`` rebases events to now at
  1x speed because the main loop ticks with the wall clock (E87).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import time
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import IO

from sentinel_edr import runner
from sentinel_edr.canaries_admin import add_canaries_arguments, cmd_canaries
from sentinel_edr.client import EventQueue, ServerClient
from sentinel_edr.config import ENV_VAR as CONFIG_ENV_VAR
from sentinel_edr.config import config_path
from sentinel_edr.enroll import read_file_head
from sentinel_edr.events import AnyEvent
from sentinel_edr.pipeline import Pipeline, default_detectors
from sentinel_edr.procsource import build_canary_watch, proc_source, seed_ai_domains
from sentinel_edr.reader import ReadStats, replay
from sentinel_edr.settings import add_settings_arguments, resolve_settings
from sentinel_edr.sources import (
    NS_PER_S,
    Source,
    SourceStats,
    drop_pids,
    pick_source,
    reorder,
    replay_source,
    tracee_source,
)

# T20 card: fixed placeholder identity and policy version for offline replay.
REPLAY_AGENT_ID = "00000000-0000-4000-8000-000000000000"
REPLAY_POLICY_VERSION = 1

# T20 card: advance detector and prune windows every 1 s of event time.
TICK_INTERVAL_NS = 1_000_000_000


def _replay_file(path: Path) -> dict:
    """Replay one NDJSON recording through a fresh ``Pipeline`` and return summary data."""
    read_stats = ReadStats()
    events = replay(path, read_stats)
    pipeline = Pipeline(
        agent_id=REPLAY_AGENT_ID,
        policy_version=lambda: REPLAY_POLICY_VERSION,
        detectors=default_detectors(),
    )

    next_tick_ns: int | None = None
    for ev in events:
        if next_tick_ns is None:
            next_tick_ns = ev.ts_ns + TICK_INTERVAL_NS
        while ev.ts_ns >= next_tick_ns:
            pipeline.tick(next_tick_ns)
            next_tick_ns += TICK_INTERVAL_NS
        pipeline.feed(ev)
    if events:
        pipeline.tick(events[-1].ts_ns)

    tree_stats = pipeline.tree.stats
    return {
        "file": str(path),
        "events": pipeline.stats.events,
        "enrolled_roots": pipeline.stats.enrolled_roots,
        "findings": dict(pipeline.stats.findings),
        "payloads": pipeline.stats.payloads,
        "tree_health": {
            "entity_mismatches": tree_stats.entity_mismatches,
            "late_events": tree_stats.late_events,
            "midstream_orphans": tree_stats.midstream_orphans,
            "reuses": tree_stats.reuses,
        },
    }


def _format_summary(summary: dict) -> str:
    findings = summary["findings"]
    findings_text = ", ".join(f"{k}={v}" for k, v in sorted(findings.items())) or "none"
    health = summary["tree_health"]
    return (
        f"{summary['file']}: "
        f"events={summary['events']} "
        f"enrolled_roots={summary['enrolled_roots']} "
        f"findings=[{findings_text}] "
        f"payloads={summary['payloads']} "
        f"tree_health(entity_mismatches={health['entity_mismatches']}, "
        f"late_events={health['late_events']}, "
        f"midstream_orphans={health['midstream_orphans']}, "
        f"reuses={health['reuses']})"
    )


def _cmd_replay(files: Sequence[Path], as_json: bool) -> int:
    summaries: list[dict] = []
    for path in files:
        try:
            summaries.append(_replay_file(path))
        except OSError as exc:
            print(f"error: cannot read {path}: {exc}", file=sys.stderr)
            return 2

    for summary in summaries:
        if as_json:
            print(json.dumps(summary))
        else:
            print(_format_summary(summary))
    return 0


class _StatsSource:
    """Thin iterator wrapper exposing ``SourceStats`` to ``runner.run`` without changing its signature."""

    def __init__(self, inner: Source, stats: SourceStats) -> None:
        self._inner = inner
        self.stats = stats

    def __iter__(self) -> Iterator[AnyEvent | None]:
        return self

    def __next__(self) -> AnyEvent | None:
        return next(self._inner)


def _find_sensor_toml(args: argparse.Namespace) -> Path | None:
    """Locate ``sensor.toml`` from CLI/env config dir, or package config default."""
    if getattr(args, "config_dir", None) is not None:
        candidate = args.config_dir / "sensor.toml"
        return candidate if candidate.is_file() else None
    env_dir = os.environ.get("SENTINEL_EDR_CONFIG_DIR")
    if env_dir:
        candidate = Path(env_dir) / "sensor.toml"
        return candidate if candidate.is_file() else None
    env_cfg = os.environ.get(CONFIG_ENV_VAR)
    if env_cfg:
        candidate = Path(env_cfg) / "sensor.toml"
        return candidate if candidate.is_file() else None
    return config_path("sensor.toml")


def _cmd_run(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Configure and execute the live or replay sensor loop."""
    settings = resolve_settings(args, os.environ, _find_sensor_toml(args), error=parser.error)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    client = ServerClient(
        settings.server_url,
        settings.state_dir / "state.json",
        timeout_s=settings.http_timeout_s,
    )
    queue = EventQueue()
    source_stats = SourceStats()
    own_pid = os.getpid()

    opened_stream: IO[bytes] | None = None
    canary_watch = None
    try:
        replay_paths: list[Path] = list(getattr(args, "replay", ()))
        if settings.source == "auto":
            try:
                chosen_source = pick_source(
                    tracee_path=settings.input_path,
                    replay_paths=replay_paths,
                    proc_pid1_comm=settings.proc_pid1_comm,
                )
            except OSError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
        else:
            chosen_source = settings.source

        # E112: live modes alarm only on manifest decoys; E125: the path is its own setting
        # (compose reads agent-sim's manifest read-only). Replay keeps configured paths.
        manifest_path: Path | None = (
            None if chosen_source == "replay" else settings.canary_manifest
        )

        if chosen_source == "replay":
            # E114 (4): --replay is the primary replay input; --source=replay still accepts
            # --input-path for compatibility with earlier callers/tests.
            if not replay_paths and settings.source == "replay" and settings.input_path is not None:
                replay_paths = [settings.input_path]
            if not replay_paths:
                print("error: --replay is required when --source=replay", file=sys.stderr)
                return 2
            missing = next((p for p in replay_paths if not p.is_file()), None)
            if missing is not None:
                print(f"error: replay file not found: {missing}", file=sys.stderr)
                return 2
            # E87: live replay rebases events to wall-clock time at 1x speed to match loop ticks.
            raw_source = replay_source(
                replay_paths,
                rebase_to_ns=time.time_ns(),
                speed=1.0,
            )
        elif chosen_source == "proc":
            canary_watch = build_canary_watch(settings.config_dir, manifest_path=manifest_path)
            raw_source = proc_source(
                min_gap_s=settings.proc_min_gap_s,
                max_gap_s=max(settings.tick_s, settings.proc_min_gap_s),
                stats=source_stats,
                canary_watch=canary_watch,
                own_pid=own_pid,
                config_dir=settings.config_dir,
            )
        else:
            if settings.input_path is not None:
                try:
                    opened_stream = settings.input_path.open("rb")
                except OSError as exc:
                    print(f"error: cannot open {settings.input_path}: {exc}", file=sys.stderr)
                    return 2
                stream = opened_stream
            else:
                stream = sys.stdin.buffer
            raw_source = tracee_source(
                stream,
                follow=True,
                poll_s=settings.tick_s,
                stats=source_stats,
            )

        hold_ns = 0 if chosen_source == "proc" else settings.reorder_ms * (NS_PER_S // 1_000)
        reordered = reorder(raw_source, hold_ns=hold_ns, stats=source_stats)
        filtered = drop_pids(reordered, lambda: {own_pid}, stats=source_stats)
        source = _StatsSource(filtered, source_stats)

        # E39, E126: live sources check model-file magic (at most 8 bytes); replay passes None
        # so replays stay deterministic.
        live_reader = read_file_head if chosen_source in ("tracee", "proc") else None

        def _build_pipeline(aid: str) -> Pipeline:
            pipeline = Pipeline(
                agent_id=aid,
                policy_version=lambda: 1,
                config_dir=settings.config_dir,
                manifest_path=manifest_path,
                detectors=default_detectors(settings.config_dir),
                prune_grace_ns=settings.prune_grace_s * NS_PER_S,
                read_file=live_reader,
            )
            if chosen_source == "proc":
                seed_ai_domains(pipeline.netmap, pipeline.ai_rules, time.time_ns())
            return pipeline

        stop_requested = False

        def _handle_signal(_signum: int, _frame: object) -> None:
            nonlocal stop_requested
            stop_requested = True

        prev_term = signal.signal(signal.SIGTERM, _handle_signal)
        prev_int = signal.signal(signal.SIGINT, _handle_signal)
        try:
            return runner.run(
                settings,
                source,
                _build_pipeline,
                client,
                queue,
                clock=time.time,
                stop=lambda: stop_requested,
            )
        finally:
            signal.signal(signal.SIGTERM, prev_term)
            signal.signal(signal.SIGINT, prev_int)
    finally:
        if canary_watch is not None:
            canary_watch.close()
        if opened_stream is not None:
            opened_stream.close()


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments and dispatch the requested subcommand."""
    parser = argparse.ArgumentParser(prog="sentinel_edr")
    subparsers = parser.add_subparsers(dest="command", required=True)

    replay_parser = subparsers.add_parser(
        "replay",
        help="replay Tracee NDJSON recordings through the detection pipeline",
    )
    replay_parser.add_argument("files", nargs="+", type=Path, help="NDJSON recording files")
    replay_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="emit one JSON object per file",
    )

    run_parser = subparsers.add_parser(
        "run",
        help="run the live or replay Sentinel EDR sensor loop",
    )
    add_settings_arguments(run_parser)
    run_parser.add_argument(
        "--replay",
        nargs="+",
        type=Path,
        default=[],
        help="Replay NDJSON recording path(s) (used by --source replay/auto, E114)",
    )

    canaries_parser = subparsers.add_parser(
        "canaries",
        help="plant, list, or remove canary decoy files",
    )
    add_canaries_arguments(canaries_parser)

    args = parser.parse_args(argv)
    if args.command == "replay":
        return _cmd_replay(args.files, args.as_json)
    if args.command == "run":
        return _cmd_run(args, run_parser)
    if args.command == "canaries":
        return cmd_canaries(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
