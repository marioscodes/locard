"""Extract a scenario's process tree from Tracee NDJSON for a smaller replay sample.

Use the evaluation root rule and keep the original lines so the sample replays the
recorded events without rewriting them.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Iterable
from pathlib import Path

from sentinel_edr.events import Fork, ProcKey
from sentinel_edr.reader import parse_event
from tools.scenarios import find_scenario_root, load_schema


def trim(lines: Iterable[str], run_id: str, uid: int) -> list[str]:
    """Keep the scenario's events and the fork that created its root, in input order."""
    original = list(lines)
    records = [(i, json.loads(line)) for i, line in enumerate(original) if line.strip()]
    # E7: resolve ancestry in event time because Tracee can interleave lines from different CPUs.
    records.sort(key=lambda row: row[1]["timestamp"])
    root = find_scenario_root(
        (parse_event(raw) for _, raw in records if raw["eventName"] == "sched_process_exec"),
        run_id,
        uid,
    )
    if root is None:
        raise ValueError(f"no scenario root found for run_id {run_id} and uid {uid}")

    members = {root}
    by_pid = {root.pid: root}
    kept: set[int] = set()
    for i, raw in records:
        pid = raw["hostProcessId"]
        start_ns = raw["threadStartTime"]
        owner = by_pid.get(pid)
        # See events.py: only the leader's thread start identifies the process directly.
        if raw["hostThreadId"] == pid:
            owner = ProcKey(pid, start_ns)
            by_pid[pid] = owner
        elif owner is not None and start_ns < owner.start_ns:
            owner = None

        if owner in members:
            kept.add(i)
        if raw["eventName"] == "sched_process_fork":
            fork = parse_event(raw)
            assert isinstance(fork, Fork)
            if not fork.is_thread:
                child = fork.child
                by_pid[child.pid] = child
                # Membership follows forks and survives exit so living descendants can extend it.
                if owner in members or child == root:
                    members.add(child)
                    kept.add(i)

    return [line for i, line in enumerate(original) if i in kept]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recording", type=Path)
    parser.add_argument("meta", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args(argv)

    try:
        meta_bytes = args.meta.read_bytes()
        meta = json.loads(meta_bytes)
        uid = load_schema()["uid"][meta["user"]]
        with args.recording.open(encoding="utf-8", newline="") as recording:
            kept = trim(recording, meta["run_id"], uid)
        args.output.write_text("".join(kept), encoding="utf-8", newline="")
        args.output.with_suffix(".meta.json").write_bytes(meta_bytes)
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(1, f"error: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
