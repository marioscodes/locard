"""Command-line entry point for Sentinel EDR (``python -m sentinel_edr``).

What: implements the ``replay`` subcommand (T20), which feeds recorded NDJSON
traces through ``Pipeline`` and prints per-file counts and tree health.

Why it is built this way:
- Keeps ``Pipeline`` pure and I/O-free: CLI argument parsing, file reading
  (sorted via ``reader.replay``, E7) and output formatting live here so tests
  can drive both the pipeline directly and the CLI subprocess.
- Uses subcommands so T22 can add ``run`` alongside ``replay`` without changing
  the CLI structure.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from sentinel_edr.pipeline import Pipeline
from sentinel_edr.reader import ReadStats, replay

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

    args = parser.parse_args(argv)
    if args.command == "replay":
        return _cmd_replay(args.files, args.as_json)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
