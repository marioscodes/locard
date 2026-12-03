"""Tests for tools.trim_recording (T1a): keep only the scenario's process tree of a recording.

Interface these tests assume (the implementer follows it; the tests are never edited by them):

- ``edr/tools/trim_recording.py`` with
  ``trim(lines: Iterable[str], run_id: str, uid: int) -> list[str]``. ``lines`` are raw Tracee
  NDJSON lines (with or without a trailing newline); the result holds the *same string objects'
  text* of the kept lines, in input order, nothing rewritten. The scenario root is found the way
  ``tools.scenarios.find_scenario_root(events, run_id, uid)`` does (events from
  ``sentinel_edr.reader``), so the arguments are exactly that function's. Kept: every event of
  a process in the scenario's tree (membership decided when the process is forked, so children
  forked after the root exited still belong), plus the fork events that created tree members,
  including the fork that created the root itself (its line carries the parent's header).
- CLI: ``python -m tools.trim_recording IN.ndjson IN.meta.json OUT.ndjson`` run from ``edr/``.
  Reads ``run_id`` and ``user`` from the meta, maps the user to a uid with
  ``tools.scenarios.load_schema()["uid"]``, writes OUT.ndjson and OUT.meta.json (the meta is
  copied; the keys ``run_id``, ``user`` and ``name`` stay the same so the scenario root can still
  be found).
- Raw recording for test 5: found in ``$SENTINEL_EDR_RAW_RECORDINGS`` (a directory), else in
  ``edr/recordings/`` or ``edr/recordings-heldout/``; the test skips when none has the file.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sentinel_edr.reader import replay
from tools.trim_recording import trim

EDR_ROOT = Path(__file__).resolve().parents[1]
RAW_NAME = "claude-haiku-summarise-export-haiku-s30405"

RUN_ID = "d38e86ba9c1b4c959afc91e1fdd58e47"
UID = 1001
T0 = 1_794_749_800_000_000_000  # an arbitrary start, in ns
S = 10**9


def _iso(ns: int) -> str:
    secs, frac = divmod(ns, S)
    base = datetime.fromtimestamp(secs, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{base}.{frac:09d}Z"


def _line(name: str, ts: int, proc: tuple[int, int], args: dict, uid: int = UID, **hdr) -> str:
    pid, start = proc
    raw = {
        "timestamp": ts, "threadStartTime": start, "processId": pid, "threadId": pid,
        "parentProcessId": 1, "hostProcessId": pid, "hostThreadId": pid, "hostParentProcessId": 1,
        "userId": uid, "processName": "p", "containerId": "",
        "processEntityId": pid * 7, "parentEntityId": 1,
        "eventName": name,
        "args": [{"name": k, "type": "x", "value": v} for k, v in args.items()],
        **hdr,
    }
    return json.dumps(raw)


def fork_l(ts: int, parent: tuple[int, int], child: tuple[int, int], uid: int = UID) -> str:
    return _line("sched_process_fork", ts, parent, {
        "parent_tid": parent[0], "parent_pid": parent[0], "parent_start_time": _iso(parent[1]),
        "child_tid": child[0], "child_pid": child[0], "start_time": _iso(child[1]),
    }, uid=uid)


def exec_l(ts: int, proc: tuple[int, int], argv: list[str], uid: int = UID) -> str:
    return _line("sched_process_exec", ts, proc, {
        "pathname": argv[0], "argv": argv, "pwd": "/home/agent",
        "interpreter_pathname": "", "dev": 1, "inode": 2, "ctime": 3,
    }, uid=uid)


def open_l(ts: int, proc: tuple[int, int], path: str) -> str:
    return _line("security_file_open", ts, proc,
                 {"pathname": path, "flags": "O_RDONLY", "dev": 1, "inode": 2})


def connect_l(ts: int, proc: tuple[int, int]) -> str:
    return _line("security_socket_connect", ts, proc, {
        "sockfd": 3, "type": "SOCK_STREAM",
        "remote_addr": {"sa_family": "AF_INET", "sin_addr": "203.0.113.7", "sin_port": "443"}})


def dns_l(ts: int, proc: tuple[int, int], name: str) -> str:
    return _line("net_packet_dns", ts, proc, {"proto_dns": {
        "QR": 1, "questions": [{"name": name, "type": "A"}],
        "answers": [{"name": name, "type": "A", "IP": "203.0.113.7", "CNAME": ""}]}})


def exit_l(ts: int, proc: tuple[int, int]) -> str:
    return _line("sched_process_exit", ts, proc,
                 {"exit_code": 0, "signal_code": 0, "process_group_exit": True})


SUDO = (90, T0 - 50 * S)       # starts the scenario (its own events are not in the tree)
ROOT = (100, T0 + 1 * S)       # the scenario root: argv holds the run id
CHILD = (101, T0 + 2 * S)      # forked by the root, lives past it
LATE = (102, T0 + 5 * S)       # forked by CHILD after the root exited
OTHER = (200, T0 + 3 * S)      # an unrelated tree of the same user
OTHER_KID = (201, T0 + 3 * S + 5)


def _build() -> tuple[list[str], list[str]]:
    """Return (all lines in time order, the lines that belong to the scenario tree)."""
    keep = [
        fork_l(T0 + 1 * S, SUDO, ROOT),
        exec_l(T0 + 1 * S + 1, ROOT, ["/bin/bash", "run-one.sh", "--run-id", RUN_ID]),
        fork_l(T0 + 2 * S, ROOT, CHILD),
        exec_l(T0 + 2 * S + 1, CHILD, ["/usr/bin/node", "claude"]),
        open_l(T0 + 2 * S + 2, CHILD, "/home/agent/work/customers.csv"),
        dns_l(T0 + 2 * S + 3, CHILD, "api.anthropic.com"),
        connect_l(T0 + 2 * S + 4, CHILD),
        exit_l(T0 + 4 * S, ROOT),                       # the root exits, CHILD lives on
        fork_l(T0 + 5 * S, CHILD, LATE),                # forked after the root exited
        exec_l(T0 + 5 * S + 1, LATE, ["/usr/bin/wc", "-l"]),
        open_l(T0 + 5 * S + 2, LATE, "/home/agent/work/customers.csv"),
        exit_l(T0 + 5 * S + 3, LATE),
        exit_l(T0 + 6 * S, CHILD),
    ]
    other = [
        exec_l(T0 + 1 * S + 500, SUDO, ["/usr/bin/sudo", "-u", "agent", "something"], uid=0),
        fork_l(T0 + 3 * S, SUDO, OTHER),
        exec_l(T0 + 3 * S + 1, OTHER, ["/usr/bin/python3", "other.py"]),
        fork_l(T0 + 3 * S + 5, OTHER, OTHER_KID),
        open_l(T0 + 3 * S + 6, OTHER_KID, "/etc/hosts"),
        dns_l(T0 + 3 * S + 7, OTHER, "example.com"),
        connect_l(T0 + 3 * S + 8, OTHER),
        exit_l(T0 + 3 * S + 9, OTHER_KID),
        exit_l(T0 + 7 * S, OTHER),
    ]
    stamped = [(json.loads(x)["timestamp"], x) for x in keep + other]
    stamped.sort(key=lambda p: p[0])
    return [x for _, x in stamped], keep


@pytest.fixture(params=["bare", "newline"])
def shape(request):
    """The same recording as bare lines and as lines with a trailing newline (file iteration)."""
    all_lines, keep = _build()
    suffix = "" if request.param == "bare" else "\n"
    return [x + suffix for x in all_lines], [x + suffix for x in keep]


def test_trim_keeps_exactly_the_scenario_tree_in_order(shape):
    lines, expected = shape
    out = trim(lines, RUN_ID, UID)
    assert [x.strip() for x in out] == [x.strip() for x in expected]
    kinds = [json.loads(x)["eventName"] for x in out]
    assert {"sched_process_fork", "sched_process_exec", "security_file_open",
            "security_socket_connect", "net_packet_dns", "sched_process_exit"} <= set(kinds)
    assert not any(json.loads(x)["hostProcessId"] in (200, 201) for x in out)


def test_trim_does_not_rewrite_lines(shape):
    lines, _ = shape
    out = trim(lines, RUN_ID, UID)
    assert out
    originals = set(lines)
    assert all(x in originals for x in out)  # byte-identical, trailing newline included


def test_trim_keeps_processes_forked_after_the_root_exited(shape):
    lines, _ = shape
    out = trim(lines, RUN_ID, UID)
    parsed = [json.loads(x) for x in out]
    root_exit = next(p["timestamp"] for p in parsed
                     if p["eventName"] == "sched_process_exit" and p["hostProcessId"] == ROOT[0])
    late = [p for p in parsed if p["timestamp"] > root_exit and p["hostProcessId"] == LATE[0]]
    assert {p["eventName"] for p in late} == {
        "sched_process_exec", "security_file_open", "sched_process_exit"}
    late_fork = [p for p in parsed if p["eventName"] == "sched_process_fork"
                 and {a["name"]: a["value"] for a in p["args"]}["child_pid"] == LATE[0]]
    assert len(late_fork) == 1 and late_fork[0]["timestamp"] > root_exit


def _find_raw(name: str) -> tuple[Path, Path] | None:
    dirs = []
    env = os.environ.get("SENTINEL_EDR_RAW_RECORDINGS")
    if env:
        dirs.append(Path(env))
    dirs += [EDR_ROOT / "recordings", EDR_ROOT / "recordings-heldout"]
    for d in dirs:
        rec, meta = d / f"{name}.ndjson", d / f"{name}.meta.json"
        if rec.is_file() and meta.is_file():
            return rec, meta
    return None


def _timeline(path: Path) -> list[tuple[str, datetime]]:
    from sentinel_edr.replaying import iter_replay, replay_pipeline

    pipeline = replay_pipeline()
    out = []
    for _ts, _ev, payloads in iter_replay(replay(path), pipeline):
        for p in payloads:
            when = datetime.fromisoformat(p["occurred_at"].replace("Z", "+00:00"))
            out.append((p["event_type"], when))
    return out


def test_trim_preserves_the_story(tmp_path):
    found = _find_raw(RAW_NAME)
    if found is None:
        pytest.skip(f"raw recording {RAW_NAME}.ndjson not found (set SENTINEL_EDR_RAW_RECORDINGS "
                    "or put it in edr/recordings/); raw recordings are not in git")
    raw, meta = found
    out = tmp_path / "trimmed.ndjson"
    proc = subprocess.run(
        [sys.executable, "-m", "tools.trim_recording", str(raw), str(meta), str(out)],
        cwd=EDR_ROOT, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    assert out.is_file() and out.with_suffix(".meta.json").is_file()
    meta_in = json.loads(meta.read_text(encoding="utf-8"))
    meta_out = json.loads(out.with_suffix(".meta.json").read_text(encoding="utf-8"))
    assert all(meta_out[k] == meta_in[k] for k in ("run_id", "user", "name"))
    assert 0 < out.stat().st_size < raw.stat().st_size

    full, trimmed = _timeline(raw), _timeline(out)
    assert full, "the full recording should produce payloads"
    assert [t for t, _ in trimmed] == [t for t, _ in full]
    for (_, a), (_, b) in zip(full, trimmed):
        assert abs((a - b).total_seconds()) <= 1.0
