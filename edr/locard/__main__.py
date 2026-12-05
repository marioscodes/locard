"""Command-line entry point for Locard (``python -m locard``).

What: implements the ``replay`` subcommand (T20) for offline summary output,
the ``run`` subcommand (T22) for running the live/replay sensor loop,
``tui`` for watching a recording or live sensor, and ``thaw`` (T39b) for
resuming processes a crashed sensor left stopped.

Why it is built this way:
- Keeps ``Pipeline`` and ``runner.run`` free of CLI/signal/stream-opening wiring so
  tests can drive both directly with fake clocks and in-memory sources.
- Uses subcommands so ``replay`` and ``run`` share one entry point without changing
  existing ``replay`` behaviour; ``run --source replay`` rebases events to now at
  1x speed because the main loop ticks with the wall clock (E87).
- The freeze (E106, E131) is assembled here, because this is where the I/O lives:
  ``run`` builds a ``Freezer`` only when ``response.toml`` says ``freeze = true``;
  ``freeze_enabled`` is that setting AND the runner's current policy mode being
  ``block``, so the default sensor stays log-only. ``replay`` never freezes.
- ``--source proc`` attributes inotify hits to the agent tree (E137): the source is built
  before the pipeline, so ``proc_source`` gets ``attribute_to``, a closure over a holder that
  ``_build_pipeline`` fills with the pipeline; until then (or with zero or several live agents)
  it returns None and hits go to the container root as before. The same mode builds the
  pipeline with ``attribution="container"`` so the evidence says so, and watches sensitive
  files as well as canaries.
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import signal
import sys
import time
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import IO

from locard import runner
from locard.canaries_admin import add_canaries_arguments, cmd_canaries
from locard.client import EventQueue, ServerClient
from locard.config import ENV_VAR as CONFIG_ENV_VAR
from locard.config import config_path
from locard.enroll import read_file_head
from locard.events import AnyEvent, ProcKey
from locard.pipeline import Pipeline
from locard.procsource import build_canary_watch, proc_source, seed_ai_domains
from locard.reader import ReadStats, replay
from locard.replaying import (
    REPLAY_AGENT_ID as REPLAY_AGENT_ID,
    REPLAY_POLICY_VERSION as REPLAY_POLICY_VERSION,
    TICK_INTERVAL_NS as TICK_INTERVAL_NS,
    iter_replay,
    replay_pipeline,
)
from locard.response import Freezer, ResponseConfig, SendSignal, load_response_config
from locard.settings import DEFAULT_STATE_DIR, add_settings_arguments, resolve_settings
from locard.sources import (
    NS_PER_S,
    Source,
    SourceStats,
    drop_pids,
    pick_source,
    reorder,
    replay_source,
    tracee_source,
)
from locard.tui_socket import FRAME_S, TuiServer, TuiSocketError
from locard.wire_names import KEY_ENV, load_key, load_known, pseudonymise

log = logging.getLogger(__name__)

# E106 (e): where the Freezer records what it stopped, inside the sensor's state dir.
FROZEN_STATE_FILE = "frozen.json"


def _load_response(config_dir: Path | None) -> ResponseConfig:
    """Read ``response.toml`` from ``config_dir`` (same rule as the other rule files) or the default."""
    return load_response_config(config_dir / "response.toml" if config_dir is not None else None)


def thaw(
    state_dir: Path,
    send_signal: SendSignal = os.kill,
    *,
    config_dir: Path | None = None,
) -> list[ProcKey]:
    """Send ``SIGCONT`` to every process listed in ``<state_dir>/frozen.json`` (E106 (e), E131).

    For a sensor that was killed while agents were frozen. Each PID's start time is checked
    first (E113), so a reused PID is never signalled; entries whose signal failed stay in the
    file. ``own_pid=0`` turns off the "never touch the sensor's own ancestors" rule: that rule
    guards ``SIGSTOP``, and this command is a separate process whose ancestors (the operator's
    shell) the sensor never stopped, so resuming is always safe.
    """
    freezer = Freezer(
        _load_response(config_dir),
        Path(state_dir) / FROZEN_STATE_FILE,
        send_signal=send_signal,
        own_pid=0,
    )
    return freezer.thaw_all()


def _cmd_thaw(state_dir: Path, config_dir: Path | None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        if config_dir is not None and not config_dir.is_dir():
            raise ValueError(f"config dir {config_dir} does not exist")
        thawed = thaw(state_dir, config_dir=config_dir)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"thawed {len(thawed)} process(es)")
    return 0


def _replay_file(path: Path) -> dict:
    """Replay one NDJSON recording through a fresh ``Pipeline`` and return summary data."""
    read_stats = ReadStats()
    events = replay(path, read_stats)
    pipeline = replay_pipeline()
    for _ in iter_replay(events, pipeline):
        pass  # The CLI reports the accumulated stats.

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


def _cmd_tui(
    recording: Path | None,
    speed: float,
    *,
    freeze: bool = False,
    attach: Path | None = None,
    no_anim: bool = False,
) -> int:
    try:
        from locard.tui.app import LocardApp
    except ModuleNotFoundError as exc:
        if exc.name != "textual":
            raise
        print("pip install 'locard[tui]'", file=sys.stderr)
        return 2
    animate = not (no_anim or os.environ.get("LOCARD_TUI_NO_ANIM") == "1")
    if attach is not None:
        app = LocardApp(attach=attach, animate=animate)
    elif not math.isfinite(speed) or speed <= 0:
        print("error: --speed must be finite and positive", file=sys.stderr)
        return 2
    else:
        app = LocardApp(recording, speed=speed, freeze=freeze, animate=animate)
    app.run()
    return app.return_code or 0


class _StatsSource:
    """Thin iterator wrapper exposing ``SourceStats`` to ``runner.run`` without changing its signature."""

    def __init__(self, inner: Source, stats: SourceStats) -> None:
        self._inner = inner
        self.stats = stats

    def __iter__(self) -> Iterator[AnyEvent | None]:
        return self

    def __next__(self) -> AnyEvent | None:
        return next(self._inner)


def _find_sensor_toml(config_dir: Path | None, parser: argparse.ArgumentParser) -> Path | None:
    """Require ``sensor.toml`` for a run-specific override and allow it in the rules dir."""
    if config_dir is None:
        env_dir = os.environ.get("LOCARD_CONFIG_DIR")
        if env_dir:
            config_dir = Path(env_dir)
    if config_dir is not None:
        if not config_dir.is_dir():
            parser.error(f"config dir {config_dir} does not exist")
        candidate = config_dir / "sensor.toml"
        if not candidate.is_file():
            parser.error(f"{candidate} not found")
        return candidate
    env_cfg = os.environ.get(CONFIG_ENV_VAR)
    if env_cfg:
        candidate = Path(env_cfg) / "sensor.toml"
        return candidate if candidate.is_file() else None
    return config_path("sensor.toml")


def _cmd_run(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Configure the sensor loop, loading one wire-name policy for live and dry-run output."""
    sensor_toml = _find_sensor_toml(args.config_dir, parser)
    settings = resolve_settings(args, os.environ, sensor_toml, error=parser.error)
    if settings.config_dir is not None and not settings.config_dir.is_dir():
        parser.error(f"config dir {settings.config_dir} does not exist")
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    try:
        key = load_key(os.environ, settings.id_key_file)
    except ValueError as exc:
        if not settings.dry_run:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        log.warning("%s; hiding unknown names without a key", exc)
        key = None
    else:
        if key is None:
            log.warning("%s is unset and no key file is configured; hiding unknown names without a key", KEY_ENV)

    try:
        known = load_known(settings.config_dir)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    def wire_name(identity: str) -> str:
        return pseudonymise(identity, key, known)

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
    tui = None
    # E137: late-bound pipeline for proc_source's attribute_to; _build_pipeline fills it.
    pipeline_holder: list[Pipeline] = []

    def _attribute_to() -> ProcKey | None:
        return pipeline_holder[-1].live_agent_root() if pipeline_holder else None

    try:
        poll_s = settings.tick_s
        if settings.tui_socket is not None:
            try:
                tui = TuiServer(settings.tui_socket)
            except TuiSocketError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            # Give the runner idle checks at the frame cadence without moving pipeline ticks.
            poll_s = min(poll_s, FRAME_S)

        replay_paths: list[Path] = list(getattr(args, "replay", ()))
        if settings.source == "auto":
            try:
                chosen_source = pick_source(
                    tracee_path=settings.input_path,
                    replay_paths=replay_paths,
                    proc_pid1_comm=settings.proc_pid1_comm,
                    wait_s=settings.tracee_wait_s,
                    max_age_s=settings.tracee_max_age_s,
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
            canary_watch = build_canary_watch(
                settings.config_dir, manifest_path=manifest_path, sensitive=True
            )
            raw_source = proc_source(
                min_gap_s=settings.proc_min_gap_s,
                max_gap_s=max(poll_s, settings.proc_min_gap_s),
                stats=source_stats,
                canary_watch=canary_watch,
                own_pid=own_pid,
                config_dir=settings.config_dir,
                attribute_to=_attribute_to,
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
                poll_s=poll_s,
                stats=source_stats,
            )

        hold_ns = 0 if chosen_source == "proc" else settings.reorder_ms * (NS_PER_S // 1_000)
        reordered = reorder(raw_source, hold_ns=hold_ns, stats=source_stats)
        filtered = drop_pids(reordered, lambda: {own_pid}, stats=source_stats)
        source = _StatsSource(filtered, source_stats)

        # E39, E126: live sources check model-file magic (at most 8 bytes); replay passes None
        # so replays stay deterministic.
        live_reader = read_file_head if chosen_source in ("tracee", "proc") else None
        # E106 (c), E131: the freeze acts only when response.toml says freeze = true AND the
        # policy mode is block. With freeze off there is no Freezer and no thaw: log only.
        try:
            response_cfg = _load_response(settings.config_dir)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        policy = runner.PolicyState()
        freezer: Freezer | None = None
        if response_cfg.freeze:
            freezer = Freezer(response_cfg, settings.state_dir / FROZEN_STATE_FILE)
            log.info("freeze is configured on; it acts only while the policy mode is block")

        def _freeze_enabled() -> bool:
            return response_cfg.freeze and policy.mode == "block"

        live_pipeline: list[Pipeline] = []

        def _push_policy_domains(domains: Mapping[str, Sequence[str]]) -> None:
            if live_pipeline:
                live_pipeline[0].set_policy_domains(domains)

        def _build_pipeline(aid: str) -> Pipeline:
            def _freeze_agent(key: ProcKey) -> str:
                # E131 responder. Only the pipeline built just below calls it, so `pipeline`
                # exists by then; the Freezer needs its tree and enrollment to pick the target.
                assert freezer is not None
                try:
                    return freezer.freeze(key, pipeline.tree, pipeline.enrollment).outcome
                except OSError as exc:
                    log.error("freeze of %s failed: %s", key, exc)
                    return "block_failed"

            pipeline = Pipeline(
                agent_id=aid,
                policy_version=lambda: 1,
                config_dir=settings.config_dir,
                manifest_path=manifest_path,
                detectors=None,
                prune_grace_ns=settings.prune_grace_s * NS_PER_S,
                read_file=live_reader,
                responder=_freeze_agent if freezer is not None else None,
                freeze_enabled=_freeze_enabled,
                attribution="container" if chosen_source == "proc" else "process",
                wire_name=wire_name,
            )
            if chosen_source == "proc":
                seed_ai_domains(pipeline.netmap, pipeline.ai_rules, time.time_ns())
            pipeline_holder[:] = [pipeline]
            live_pipeline[:] = [pipeline]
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
                thaw=freezer.thaw_all if freezer is not None else None,
                policy=policy,
                # E133, E39: only live sources take policy domains; replay stays deterministic.
                on_policy_domains=_push_policy_domains if chosen_source in ("tracee", "proc") else None,
                tui=tui,
                collector_source=chosen_source,
            )
        finally:
            signal.signal(signal.SIGTERM, prev_term)
            signal.signal(signal.SIGINT, prev_int)
    finally:
        if tui is not None:
            tui.close()
        if canary_watch is not None:
            canary_watch.close()
        if opened_stream is not None:
            opened_stream.close()


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments and dispatch the requested subcommand."""
    parser = argparse.ArgumentParser(prog="locard")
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

    tui_parser = subparsers.add_parser("tui", help="watch a replay or a live sensor in the terminal")
    tui_input = tui_parser.add_mutually_exclusive_group(required=True)
    tui_input.add_argument(
        "recording", nargs="?", type=Path, metavar="RECORDING", help="NDJSON recording file",
    )
    tui_input.add_argument("--attach", type=Path, metavar="PATH", help="live sensor socket")
    tui_parser.add_argument("--speed", type=float, help="replay speed (default: 1)")
    tui_parser.add_argument("--freeze", action="store_true", help="show simulated freezes in replay")
    tui_parser.add_argument("--no-anim", action="store_true", help="disable display animations")

    run_parser = subparsers.add_parser(
        "run",
        help="run the live or replay Locard loop",
    )
    add_settings_arguments(run_parser)
    run_parser.add_argument(
        "--tracee-wait-s",
        type=float,
        default=0.0,  # T62 card: waiting is opt-in.
        help="Seconds to wait for Tracee input in auto mode",
    )
    run_parser.add_argument(
        "--tracee-max-age-s",
        type=float,
        default=None,  # T62 card: age filtering is opt-in.
        help="Maximum Tracee input age in seconds in auto mode",
    )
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
    thaw_parser = subparsers.add_parser(
        "thaw",
        help="resume (SIGCONT) the processes listed in <state-dir>/frozen.json (E106)",
    )
    thaw_parser.add_argument(
        "--state-dir",
        type=Path,
        default=Path(os.environ.get("LOCARD_STATE_DIR", str(DEFAULT_STATE_DIR))),
        help=f"sensor state directory (default: $LOCARD_STATE_DIR or {DEFAULT_STATE_DIR})",
    )
    thaw_parser.add_argument(
        "--config-dir",
        type=Path,
        default=None,
        help="config directory holding response.toml (default: LOCARD_CONFIG or package config)",
    )

    args = parser.parse_args(argv)
    if args.command == "thaw":
        return _cmd_thaw(args.state_dir, args.config_dir)
    if args.command == "replay":
        return _cmd_replay(args.files, args.as_json)
    if args.command == "tui":
        if args.attach is not None and (args.speed is not None or args.freeze):
            tui_parser.error("--speed and --freeze require a recording")
        speed = args.speed if args.speed is not None else 1.0
        return _cmd_tui(
            args.recording, speed, freeze=args.freeze, attach=args.attach, no_anim=args.no_anim,
        )
    if args.command == "run":
        return _cmd_run(args, run_parser)
    if args.command == "canaries":
        return cmd_canaries(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
