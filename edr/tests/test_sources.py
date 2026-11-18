"""Test source adapters and auto selection with controlled inputs and clocks (T21, T62)."""

from __future__ import annotations

import json
import logging
import os
import select
import threading
from collections.abc import Callable
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path
from typing import Any

import pytest

from sentinel_edr.events import AnyEvent, Connect, Dns, Exec, Exit, FileOpen, Fork, ProcKey
from sentinel_edr.reader import read_events
from sentinel_edr.settings import Settings
from sentinel_edr.sources import SourceStats, drop_pids, pick_source, reorder, replay_source, tracee_source
from sentinel_edr.tree import ProcessTree
from tests.factories import exec_, exit_, fork, open_
from tests.recordings import recording_paths

MS = 1_000_000
SEC = 1_000_000_000

RECORDINGS_DIR = Path(__file__).resolve().parents[1] / "recordings"
RECORDINGS = recording_paths(RECORDINGS_DIR, "*.ndjson")


class _FakeClock:
    def __init__(self, on_sleep: Callable[[float], None] | None = None) -> None:
        self.elapsed = 0.0
        self.sleeps: list[float] = []
        self.on_sleep = on_sleep

    def now(self) -> float:
        return 1_000_000.0 + self.elapsed

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.elapsed += seconds
        if self.on_sleep is not None:
            self.on_sleep(self.elapsed)


def _matching_proc_root(tmp_path: Path) -> Path:
    proc_root = tmp_path / "proc"
    pid1 = proc_root / "1"
    pid1.mkdir(parents=True)
    (pid1 / "comm").write_text("agent-sim\n", encoding="utf-8")
    return proc_root


def test_pick_source_waits_for_tracee_file(tmp_path: Path) -> None:
    tracee_path = tmp_path / "tracee.ndjson"

    def create_tracee(elapsed: float) -> None:
        if elapsed >= 3.0:
            tracee_path.touch()

    clock = _FakeClock(create_tracee)
    assert pick_source(
        tracee_path=tracee_path,
        proc_root=_matching_proc_root(tmp_path),
        proc_pid1_comm="agent-sim",
        wait_s=15.0,
        now=clock.now,
        sleep=clock.sleep,
    ) == "tracee"
    assert clock.sleeps == [1.0, 1.0, 1.0]


def test_pick_source_gives_up_after_wait(tmp_path: Path) -> None:
    clock = _FakeClock()
    assert pick_source(
        tracee_path=tmp_path / "missing.ndjson",
        proc_root=_matching_proc_root(tmp_path),
        proc_pid1_comm="agent-sim",
        wait_s=15.0,
        now=clock.now,
        sleep=clock.sleep,
    ) == "proc"
    assert clock.elapsed == pytest.approx(15.0)


def test_pick_source_ignores_stale_file(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    tracee_path = tmp_path / "tracee.ndjson"
    tracee_path.touch()
    clock = _FakeClock()
    mtime = clock.now() - 600.0
    os.utime(tracee_path, (mtime, mtime))

    with caplog.at_level(logging.INFO):
        chosen = pick_source(
            tracee_path=tracee_path,
            proc_root=_matching_proc_root(tmp_path),
            proc_pid1_comm="agent-sim",
            max_age_s=120.0,
            now=clock.now,
            sleep=clock.sleep,
        )
    assert chosen != "tracee"
    assert any("stale" in record.getMessage().lower() for record in caplog.records)


def test_pick_source_fresh_file_immediate(tmp_path: Path) -> None:
    tracee_path = tmp_path / "tracee.ndjson"
    tracee_path.touch()
    clock = _FakeClock()
    mtime = clock.now() - 5.0
    os.utime(tracee_path, (mtime, mtime))

    assert pick_source(
        tracee_path=tracee_path,
        proc_root=tmp_path / "no-proc",
        wait_s=15.0,
        max_age_s=120.0,
        now=clock.now,
        sleep=clock.sleep,
    ) == "tracee"
    assert clock.sleeps == []


def test_pick_source_defaults_unchanged(tmp_path: Path) -> None:
    tracee_path = tmp_path / "tracee.ndjson"
    tracee_path.touch()
    os.utime(tracee_path, (1_000_000.0, 1_000_000.0))
    proc_root = _matching_proc_root(tmp_path)
    missing_tracee = tmp_path / "missing.ndjson"

    assert pick_source(
        tracee_path=tracee_path, proc_root=proc_root, proc_pid1_comm="agent-sim"
    ) == "tracee"
    assert pick_source(
        tracee_path=missing_tracee, proc_root=proc_root, proc_pid1_comm="agent-sim"
    ) == "proc"
    with pytest.raises(FileNotFoundError):
        pick_source(tracee_path=missing_tracee, proc_root=tmp_path / "no-proc")


@pytest.mark.parametrize(
    ("tracee_flags", "wait_s", "max_age_s"),
    [
        (("--tracee-wait-s", "15", "--tracee-max-age-s", "120"), 15.0, 120.0),
        ((), 0.0, None),
    ],
    ids=["explicit", "default"],
)
def test_cli_tracee_flags_parsed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tracee_flags: tuple[str, ...],
    wait_s: float,
    max_age_s: float | None,
) -> None:
    import sentinel_edr.__main__ as main_mod

    captured: list[Settings] = []
    source_calls: list[dict[str, Any]] = []

    def fake_run(settings: Settings, *args: Any, **kwargs: Any) -> int:
        captured.append(settings)
        return 0

    def fake_pick_source(**kwargs: Any) -> str:
        source_calls.append(kwargs)
        return "replay"

    monkeypatch.setattr(main_mod.runner, "run", fake_run)
    monkeypatch.setattr(main_mod, "pick_source", fake_pick_source)
    replay_path = tmp_path / "sample.ndjson"
    replay_path.touch()
    assert main_mod.main([
        "run", "--source", "auto", *tracee_flags,
        "--replay", str(replay_path), "--dry-run", "--state-dir", str(tmp_path / "state"),
    ]) == 0
    source_kwargs, = source_calls
    assert source_kwargs["wait_s"] == wait_s
    if max_age_s is None:
        assert source_kwargs["max_age_s"] is None
    else:
        assert source_kwargs["max_age_s"] == max_age_s
        settings, = captured
        assert isinstance(settings.tracee_wait_s, float)
        assert isinstance(settings.tracee_max_age_s, float)
        assert settings.tracee_wait_s == wait_s
        assert settings.tracee_max_age_s == max_age_s


def _ns_to_iso(ns: int) -> str:
    secs, rem = divmod(ns, SEC)
    stamp = datetime.fromtimestamp(secs, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{stamp}.{rem:09d}Z"


def _to_tracee_line(ev: AnyEvent) -> str:
    """Serialize a factory-built event as a Tracee JSON line compatible with reader.parse_event."""
    raw: dict[str, object] = {
        "timestamp": ev.ts_ns,
        "hostProcessId": ev.pid,
        "hostThreadId": ev.tid,
        "hostParentProcessId": ev.ppid,
        "userId": ev.uid,
        "processName": ev.comm,
        "threadStartTime": ev.thread_start_ns,
        "processEntityId": ev.entity_id,
        "parentEntityId": ev.parent_entity_id,
        "containerId": ev.container_id,
    }
    if isinstance(ev, Fork):
        event_name = "sched_process_fork"
        args: dict[str, object] = {
            "parent_pid": ev.parent_pid,
            "parent_tid": ev.parent_tid,
            "parent_start_time": _ns_to_iso(ev.parent_start_ns),
            "child_pid": ev.child_pid,
            "child_tid": ev.child_tid,
            "start_time": _ns_to_iso(ev.child_start_ns),
        }
    elif isinstance(ev, Exec):
        event_name = "sched_process_exec"
        args = {
            "pathname": ev.pathname,
            "argv": list(ev.argv),
            "interpreter_pathname": ev.interpreter,
            "pwd": ev.cwd,
            "dev": ev.dev,
            "inode": ev.inode,
            "ctime": ev.ctime,
            "sha256": ev.sha256,
        }
    elif isinstance(ev, Exit):
        event_name = "sched_process_exit"
        args = {
            "exit_code": ev.exit_code,
            "signal_code": ev.signal,
            "process_group_exit": ev.process_exit,
        }
    elif isinstance(ev, FileOpen):
        event_name = "security_file_open"
        args = {
            "pathname": ev.pathname,
            "flags": ev.flags,
            "dev": ev.dev,
            "inode": ev.inode,
        }
    elif isinstance(ev, Connect):
        event_name = "security_socket_connect"
        if ev.family == "AF_UNIX":
            sa: dict[str, object] = {"sa_family": "AF_UNIX", "sun_path": ev.unix_path}
        elif ev.family == "AF_INET6":
            sa = {"sa_family": "AF_INET6", "sin6_addr": ev.addr, "sin6_port": str(ev.port)}
        else:
            sa = {"sa_family": ev.family, "sin_addr": ev.addr, "sin_port": str(ev.port)}
        args = {"remote_addr": sa}
    elif isinstance(ev, Dns):
        event_name = "net_packet_dns"
        args = {
            "proto_dns": {
                "QR": 1 if ev.is_response else 0,
                "questions": [{"name": q} for q in ev.questions],
                "answers": [
                    {
                        "name": a.name,
                        "type": a.type,
                        "IP": a.value if a.type in ("A", "AAAA") else "",
                        "CNAME": a.value if a.type == "CNAME" else "",
                    }
                    for a in ev.answers
                ],
            }
        }
    else:
        raise TypeError(f"unsupported event type: {type(ev).__name__}")

    raw["eventName"] = event_name
    raw["args"] = [{"name": k, "type": "x", "value": v} for k, v in args.items()]
    return json.dumps(raw)


def _write_ndjson(path: Path, events: list[AnyEvent]) -> Path:
    path.write_text("".join(_to_tracee_line(ev) + "\n" for ev in events), encoding="utf-8")
    return path


def _keys_in(events: list[AnyEvent]) -> set[ProcKey]:
    keys: set[ProcKey] = set()
    for ev in events:
        keys.add(ProcKey(ev.pid, ev.thread_start_ns))
        if isinstance(ev, Fork):
            keys.add(ProcKey(ev.parent_pid, ev.parent_start_ns))
            keys.add(ev.child)
    return keys


def test_tracee_source_parses_lines() -> None:
    events = [
        fork(t=10, parent=(100, 1), child=(200, 10)),
        exec_(t=11, proc=(200, 10), path="/usr/bin/python3", argv=["python3", "a.py"]),
        open_(t=12, proc=(200, 10), path="/etc/hosts"),
    ]
    payload = "".join(_to_tracee_line(ev) + "\n" for ev in events).encode("utf-8")

    r_fd, w_fd = os.pipe()
    try:
        os.write(w_fd, payload)
    finally:
        os.close(w_fd)

    stats = SourceStats()
    with os.fdopen(r_fd, "rb") as stream:
        got = list(tracee_source(stream, follow=False, stats=stats, wait=lambda _s, _t: True))

    assert got == events
    assert stats.bad_lines == 0


def test_tracee_source_partial_line(tmp_path: Path) -> None:
    ev = exec_(t=100, proc=(200, 10), path="/usr/bin/git", argv=["git", "status"])
    raw = (_to_tracee_line(ev) + "\n").encode("utf-8")
    split = len(raw) // 2
    chunk1, chunk2 = raw[:split], raw[split:]

    path = tmp_path / "tracee.ndjson"
    path.write_bytes(chunk1)

    ready = False

    def fake_wait(_stream: object, _timeout: float) -> bool:
        return ready

    stats = SourceStats()
    with open(path, "rb") as stream:
        src = tracee_source(stream, follow=True, poll_s=0.1, stats=stats, wait=fake_wait)
        assert next(src) is None
        assert stats.bad_lines == 0

        with open(path, "ab") as writer:
            writer.write(chunk2)
        ready = True

        assert next(src) == ev
        assert stats.bad_lines == 0


def test_tracee_source_bad_line_skipped() -> None:
    ev1 = exec_(t=10, proc=(100, 1), path="/usr/bin/bash", argv=["bash"])
    ev2 = open_(t=20, proc=(100, 1), path="/etc/passwd")
    payload = "\n".join([_to_tracee_line(ev1), "{not valid json", _to_tracee_line(ev2)]) + "\n"

    r_fd, w_fd = os.pipe()
    try:
        os.write(w_fd, payload.encode("utf-8"))
    finally:
        os.close(w_fd)

    stats = SourceStats()
    with os.fdopen(r_fd, "rb") as stream:
        got = list(tracee_source(stream, follow=False, stats=stats, wait=lambda _s, _t: True))

    assert got == [ev1, ev2]
    assert stats.bad_lines == 1


def test_tracee_source_follow_idle_tick(tmp_path: Path) -> None:
    path = tmp_path / "tracee.ndjson"
    path.write_bytes(b"")

    ev = exec_(t=50, proc=(300, 20), path="/usr/bin/python3", argv=["python3"])
    ready = False
    waits: list[float] = []

    def fake_wait(_stream: object, timeout: float) -> bool:
        waits.append(timeout)
        return ready

    stats = SourceStats()
    with open(path, "rb") as stream:
        src = tracee_source(stream, follow=True, poll_s=0.25, stats=stats, wait=fake_wait)
        assert next(src) is None
        assert waits == [0.25]

        with open(path, "ab") as writer:
            writer.write((_to_tracee_line(ev) + "\n").encode("utf-8"))
        ready = True

        assert next(src) == ev


def test_replay_source_in_time_order(tmp_path: Path) -> None:
    e100 = exec_(t=100, proc=(100, 1), path="/usr/bin/bash", argv=["bash"])
    e200 = open_(t=200, proc=(100, 1), path="/etc/hosts")
    e300 = exit_(t=300, proc=(100, 1))
    path = _write_ndjson(tmp_path / "unordered.ndjson", [e300, e100, e200])

    got = list(replay_source([path]))

    assert got == [e100, e200, e300]


def test_replay_rebase_shifts_all_times(tmp_path: Path) -> None:
    parent = (100, 500)
    child = (200, 1000)
    e1 = fork(t=1000, parent=parent, child=child)
    e2 = exec_(t=1200, proc=child, path="/usr/bin/python3", argv=["python3", "app.py"])
    e3 = exit_(t=1500, proc=child)
    path = _write_ndjson(tmp_path / "rebase.ndjson", [e1, e2, e3])

    target_ns = 5 * SEC
    offset = target_ns - 1000
    got = [ev for ev in replay_source([path], rebase_to_ns=target_ns) if ev is not None]

    assert len(got) == 3
    assert got[0].ts_ns == target_ns
    assert got[1].ts_ns == 1200 + offset
    assert got[2].ts_ns == 1500 + offset

    rebased_fork = got[0]
    assert isinstance(rebased_fork, Fork)
    assert rebased_fork.thread_start_ns == 500 + offset
    assert rebased_fork.parent_start_ns == 500 + offset
    assert rebased_fork.child_start_ns == 1000 + offset

    assert got[1].thread_start_ns == 1000 + offset
    assert got[2].thread_start_ns == 1000 + offset
    assert rebased_fork.child == ProcKey(got[1].pid, got[1].thread_start_ns)
    assert rebased_fork.child == ProcKey(got[2].pid, got[2].thread_start_ns)


def test_replay_loop_new_keys(tmp_path: Path) -> None:
    parent = (100, 500)
    child = (200, 1000)
    events = [
        fork(t=1000, parent=parent, child=child),
        exec_(t=1200, proc=child, path="/usr/bin/python3", argv=["python3", "app.py"]),
        exit_(t=1500, proc=child),
    ]
    path = _write_ndjson(tmp_path / "loop.ndjson", events)

    taken = [ev for ev in islice(replay_source([path], loop=True), 6) if ev is not None]
    assert len(taken) == 6
    pass1, pass2 = taken[:3], taken[3:]

    assert _keys_in(pass1).isdisjoint(_keys_in(pass2))
    assert pass1[-1].ts_ns < pass2[0].ts_ns
    assert [ev.ts_ns for ev in taken] == sorted(ev.ts_ns for ev in taken)


def test_replay_real_time_uses_sleep(tmp_path: Path) -> None:
    events = [
        exec_(t=1_000_000_000, proc=(100, 1), path="/usr/bin/bash", argv=["bash"]),
        open_(t=1_400_000_000, proc=(100, 1), path="/etc/hosts"),
        exit_(t=2_500_000_000, proc=(100, 1)),
    ]
    path = _write_ndjson(tmp_path / "span.ndjson", events)

    sleeps: list[float] = []
    got = list(replay_source([path], speed=1.0, sleep=sleeps.append))

    assert len(got) == 3
    assert all(s >= 0 for s in sleeps)
    assert abs(sum(sleeps) - 1.5) <= 0.001


def test_reorder_sorts_within_hold() -> None:
    e0 = exec_(t=0, proc=(100, 1), path="/usr/bin/bash", argv=["bash"])
    e30 = open_(t=30 * MS, proc=(100, 1), path="/tmp/b")
    e10 = open_(t=10 * MS, proc=(100, 1), path="/tmp/a")
    e200 = exit_(t=200 * MS, proc=(100, 1))

    eof = False

    def feed():
        nonlocal eof
        yield e0
        yield e30
        yield e10
        yield e200
        eof = True

    stats = SourceStats()
    out = reorder(feed(), stats=stats)

    first_three = [next(out), next(out), next(out)]
    assert not eof
    assert first_three == [e0, e10, e30]
    assert list(out) == [e200]
    assert stats.late == 0


def test_reorder_idle_tick_flushes() -> None:
    e30 = open_(t=30 * MS, proc=(100, 1), path="/tmp/b")
    e10 = open_(t=10 * MS, proc=(100, 1), path="/tmp/a")

    stats = SourceStats()
    got = list(reorder(iter([e30, e10, None]), stats=stats))

    assert got == [e10, e30, None]


def test_reorder_late_event_counted() -> None:
    e1 = exec_(t=100 * MS, proc=(100, 1), path="/usr/bin/bash", argv=["bash"])
    e2 = exit_(t=300 * MS, proc=(100, 1))
    e_late = open_(t=50 * MS, proc=(100, 1), path="/tmp/late")

    stats = SourceStats()
    got = list(reorder(iter([e1, e2, e_late]), stats=stats))

    assert got == [e1, e_late, e2]
    assert stats.late == 1


@pytest.mark.skipif(not RECORDINGS, reason="needs edr/recordings/*.ndjson")
def test_reorder_recordings_in_file_order() -> None:
    failures: list[str] = []
    for path in RECORDINGS:
        stats = SourceStats()
        tree = ProcessTree()
        for ev in reorder(read_events(path), stats=stats):
            if ev is not None:
                tree.apply(ev)

        if stats.late != 0:
            failures.append(f"{path.name}: late={stats.late}")
        for counter in ("entity_mismatches", "late_events", "midstream_orphans"):
            val = getattr(tree.stats, counter)
            if val != 0:
                failures.append(f"{path.name}: {counter}={val}")

    assert not failures, "\n".join(failures)


def test_drop_pids() -> None:
    e10 = exec_(t=10, proc=(10, 1), path="/usr/bin/python3", argv=["python3"])
    e20 = exec_(t=20, proc=(20, 1), path="/usr/bin/git", argv=["git"])

    stats = SourceStats()
    got = list(drop_pids(iter([e10, e20]), lambda: {10}, stats=stats))

    assert got == [e20]
    assert stats.dropped_own == 1


def test_follow_pipe_idle_yields_none_without_blocking() -> None:
    r_fd, w_fd = os.pipe()
    stream = os.fdopen(r_fd, "rb")
    stats = SourceStats()
    result: list[object] = []
    err: list[BaseException] = []

    def worker() -> None:
        try:
            src = tracee_source(stream, follow=True, poll_s=0.05, stats=stats)
            result.append(next(src))
        except BaseException as exc:
            err.append(exc)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(timeout=1.0)
    try:
        assert not thread.is_alive(), "tracee_source blocked on idle pipe"
        assert not err
        assert result == [None]
    finally:
        os.close(w_fd)
        thread.join(timeout=0.5)
        stream.close()


@pytest.mark.parametrize("follow", [False, True])
def test_pipe_eof_ends_source(follow: bool) -> None:
    r_fd, w_fd = os.pipe()
    os.close(w_fd)

    calls = 0

    def spy_select_wait(stream_obj: object, timeout: float) -> bool:
        nonlocal calls
        calls += 1
        assert calls <= 5, "tracee_source spun on closed pipe EOF"
        ready, _, _ = select.select([stream_obj], [], [], timeout)
        return bool(ready)

    stats = SourceStats()
    with os.fdopen(r_fd, "rb") as stream:
        got = list(
            tracee_source(stream, follow=follow, poll_s=0.05, stats=stats, wait=spy_select_wait)
        )

    assert got == []


def test_regular_file_no_follow_reads_to_end(tmp_path: Path) -> None:
    events = [
        fork(t=10, parent=(100, 1), child=(200, 10)),
        exec_(t=11, proc=(200, 10), path="/usr/bin/python3", argv=["python3", "a.py"]),
        open_(t=12, proc=(200, 10), path="/etc/hosts"),
    ]
    path = _write_ndjson(tmp_path / "events.ndjson", events)

    stats = SourceStats()
    with open(path, "rb") as stream:
        got = list(islice(tracee_source(stream, follow=False, poll_s=0.01, stats=stats), 5))

    assert got == events


def test_reorder_max_held_forces_oldest() -> None:
    e30 = open_(t=30 * MS, proc=(100, 1), path="/tmp/30")
    e10 = open_(t=10 * MS, proc=(100, 1), path="/tmp/10")
    e40 = open_(t=40 * MS, proc=(100, 1), path="/tmp/40")
    e20 = open_(t=20 * MS, proc=(100, 1), path="/tmp/20")
    e50 = open_(t=50 * MS, proc=(100, 1), path="/tmp/50")

    eof = False

    def feed():
        nonlocal eof
        for ev in (e30, e10, e40, e20, e50):
            yield ev
        eof = True

    stats = SourceStats()
    out = reorder(feed(), max_held=3, stats=stats)

    early = [next(out), next(out)]
    assert not eof
    assert early == [e10, e20]
    assert stats.forced == 2
    assert list(out) == [e30, e40, e50]
    assert stats.late == 0
