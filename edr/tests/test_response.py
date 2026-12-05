"""Tests for locard.response (T39a card in docs/TASKS.md; E3, E106, E113).

Open details resolved here with the simplest shape (listed under Questions in the T39a report,
and codified in E113):
1. ``read_stat(pid: int) -> tuple[int, int] | None`` returns ``(ppid, start_time)`` (fields 4 and
   22 of ``/proc/<pid>/stat``, parsed after the last ``)``, converted to ``ProcKey.start_ns``'s
   clock), or ``None`` when the process entry is missing or unreadable. ``Freezer`` matches start
   times within ``start_match_tolerance_ms`` (E113).
2. ``list_pids() -> Sequence[int]`` returns the numeric PIDs currently visible in ``/proc``.
3. ``<state_dir>/frozen.json`` stores a JSON list of ``[pid, start_time]`` 2-element integer pairs
   (e.g. ``[[200, 20], [201, 21]]``), matching ``ProcKey`` tuple serialisation. ``thaw_all()``
   clears it to ``[]`` (or removes the file).
4. ``edr/config/response.toml`` uses one ``[<param>]`` table per setting (``freeze``, ``protect``,
   ``max_passes``, ``start_match_tolerance_ms``) with ``value`` and ``source`` (E91 convention).
"""

from __future__ import annotations

import json
import logging
import signal
import tomllib
from pathlib import Path

from typing import Any

import pytest

from locard.enroll import Enrollment, Signal, load_ai_signal_rules
from locard.events import AnyEvent, Dns, ProcKey
from locard.netmap import NetMap
from locard.tree import ProcessTree
from tests.factories import connect, dns_answer, exec_, fork, open_

EDR_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = EDR_ROOT / "config" / "response.toml"
CONFIG_FIELDS = ("freeze", "protect", "max_passes", "start_match_tolerance_ms")
FAKE_SENSOR_PID = 9000


def _default_cfg(
    *,
    freeze: bool = True,
    protect: frozenset[str] = frozenset({"init", "systemd", "sshd", "tmux"}),
    max_passes: int = 5,
    start_match_tolerance_ms: int = 1000,
) -> Any:
    from locard.response import ResponseConfig

    return ResponseConfig(
        freeze=freeze,
        protect=protect,
        max_passes=max_passes,
        start_match_tolerance_ms=start_match_tolerance_ms,
    )


def _make_freezer(*args: Any, **kwargs: Any) -> Any:
    from locard.response import Freezer

    return Freezer(*args, **kwargs)


def _new_enrollment() -> tuple[ProcessTree, NetMap, Enrollment]:
    tree = ProcessTree()
    rules = load_ai_signal_rules()
    netmap = NetMap(protect=rules.is_ai_domain)
    enroll = Enrollment(tree, netmap, rules)
    return tree, netmap, enroll


def _step(
    tree: ProcessTree,
    netmap: NetMap,
    enroll: Enrollment,
    ev: AnyEvent,
) -> Signal | None:
    node = tree.apply(ev)
    if node is None:
        return None
    if isinstance(ev, Dns):
        netmap.apply(ev, node.key)
    return enroll.observe(ev, node)


def _enroll_via_dns(
    tree: ProcessTree,
    netmap: NetMap,
    enroll: Enrollment,
    proc: ProcKey,
    t: int,
    domain: str = "api.anthropic.com",
    ip: str = "1.2.3.4",
) -> Signal:
    _step(tree, netmap, enroll, dns_answer(t, proc, domain, ip))
    sig = _step(tree, netmap, enroll, connect(t + 1, proc, addr=ip, port=443))
    assert sig is not None
    return sig


def test_target_is_nearest_process_with_own_signal(tmp_path: Path) -> None:
    tree, netmap, enroll = _new_enrollment()
    ide = ProcKey(100, 10)
    bash1 = ProcKey(200, 20)
    claude = ProcKey(300, 30)
    bash_c = ProcKey(400, 40)
    cat = ProcKey(500, 50)

    _step(tree, netmap, enroll, exec_(t=10, proc=ide, path="/usr/bin/code", argv=["code"]))
    _enroll_via_dns(tree, netmap, enroll, ide, t=11, domain="api.openai.com", ip="1.2.3.4")

    _step(tree, netmap, enroll, fork(t=20, parent=ide, child=bash1))
    _step(tree, netmap, enroll, exec_(t=21, proc=bash1, path="/usr/bin/bash", argv=["bash"]))

    _step(tree, netmap, enroll, fork(t=30, parent=bash1, child=claude))
    _step(
        tree,
        netmap,
        enroll,
        exec_(t=31, proc=claude, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]),
    )
    assert tree.get(claude) is not None and tree.get(claude).identity == "node:claude"
    _enroll_via_dns(tree, netmap, enroll, claude, t=32, domain="api.anthropic.com", ip="1.2.3.5")

    _step(tree, netmap, enroll, fork(t=40, parent=claude, child=bash_c))
    _step(
        tree,
        netmap,
        enroll,
        exec_(t=41, proc=bash_c, path="/usr/bin/bash", argv=["bash", "-c", "cat ~/.aws/credentials.old"]),
    )

    _step(tree, netmap, enroll, fork(t=50, parent=bash_c, child=cat))
    _step(
        tree,
        netmap,
        enroll,
        exec_(t=51, proc=cat, path="/usr/bin/cat", argv=["cat", "/home/dev/.aws/credentials.old"]),
    )
    _step(tree, netmap, enroll, open_(t=52, proc=cat, path="/home/dev/.aws/credentials.old"))

    stats = {
        100: (1, 10),
        200: (100, 20),
        300: (200, 30),
        400: (300, 40),
        500: (400, 50),
    }
    calls: list[tuple[int, int]] = []
    freezer = _make_freezer(
        _default_cfg(),
        tmp_path / "frozen.json",
        send_signal=lambda pid, sig: calls.append((pid, sig)),
        read_stat=stats.get,
        list_pids=lambda: list(stats),
        own_pid=FAKE_SENSOR_PID,
    )

    from locard.response import FreezeResult

    assert freezer.target(cat, tree, enroll) == claude
    res = freezer.freeze(cat, tree, enroll)
    assert isinstance(res, FreezeResult)
    assert res.target == claude
    assert res.blocked is True
    assert set(res.stopped) == {claude, bash_c, cat}
    assert ide not in res.stopped
    assert bash1 not in res.stopped
    assert {pid for pid, _ in calls} == {300, 400, 500}


def test_freeze_stops_target_first_then_descendants(tmp_path: Path) -> None:
    tree, netmap, enroll = _new_enrollment()
    target = ProcKey(200, 20)
    child1 = ProcKey(201, 21)
    child2 = ProcKey(202, 22)
    grandchild = ProcKey(203, 23)

    _step(
        tree,
        netmap,
        enroll,
        exec_(t=20, proc=target, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]),
    )
    _enroll_via_dns(tree, netmap, enroll, target, t=21)

    _step(tree, netmap, enroll, fork(t=22, parent=target, child=child1))
    _step(tree, netmap, enroll, exec_(t=23, proc=child1, path="/usr/bin/bash", argv=["bash"]))

    _step(tree, netmap, enroll, fork(t=24, parent=target, child=child2))
    _step(tree, netmap, enroll, exec_(t=25, proc=child2, path="/usr/bin/git", argv=["git", "status"]))

    _step(tree, netmap, enroll, fork(t=26, parent=child1, child=grandchild))
    _step(tree, netmap, enroll, exec_(t=27, proc=grandchild, path="/usr/bin/cat", argv=["cat", "x"]))

    stats = {
        200: (1, 20),
        201: (200, 21),
        202: (200, 22),
        203: (201, 23),
    }
    calls: list[tuple[int, int]] = []
    freezer = _make_freezer(
        _default_cfg(),
        tmp_path / "frozen.json",
        send_signal=lambda pid, sig: calls.append((pid, sig)),
        read_stat=stats.get,
        list_pids=lambda: list(stats),
        own_pid=FAKE_SENSOR_PID,
    )

    res = freezer.freeze(grandchild, tree, enroll)
    assert res.target == target
    assert res.blocked is True
    assert len(calls) == 4
    assert calls[0] == (target.pid, signal.SIGSTOP)
    assert [sig for _, sig in calls] == [signal.SIGSTOP] * 4
    assert {pid for pid, _ in calls[1:]} == {201, 202, 203}
    assert res.stopped[0] == target
    assert set(res.stopped) == {target, child1, child2, grandchild}
    assert len(res.stopped) == 4


def test_rescan_catches_new_child(tmp_path: Path) -> None:
    tree, netmap, enroll = _new_enrollment()
    target = ProcKey(200, 20)
    _step(
        tree,
        netmap,
        enroll,
        exec_(t=20, proc=target, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]),
    )
    _enroll_via_dns(tree, netmap, enroll, target, t=21)

    # Scan 1 sees child 201 (spawned by 200 after the tree snapshot); scan 2 sees a new child 202
    # (spawned by 201 just before 201 was stopped); scan 3 sees nothing new and ends the loop.
    stats: dict[int, tuple[int, int]] = {
        200: (1, 20),
        201: (200, 21),
    }
    scan_count = 0

    def list_pids() -> list[int]:
        nonlocal scan_count
        scan_count += 1
        if scan_count == 2:
            stats[202] = (201, 22)
        return list(stats)

    calls: list[tuple[int, int]] = []
    freezer = _make_freezer(
        _default_cfg(max_passes=5),
        tmp_path / "frozen.json",
        send_signal=lambda pid, sig: calls.append((pid, sig)),
        read_stat=stats.get,
        list_pids=list_pids,
        own_pid=FAKE_SENSOR_PID,
    )

    res = freezer.freeze(target, tree, enroll)
    assert res.blocked is True
    assert (202, signal.SIGSTOP) in calls
    assert set(res.stopped) == {ProcKey(200, 20), ProcKey(201, 21), ProcKey(202, 22)}
    assert scan_count == 3  # stopped after the 3rd scan found nothing new (< max_passes=5)


def test_rescan_bounded_by_max_passes(tmp_path: Path) -> None:
    tree, netmap, enroll = _new_enrollment()
    target = ProcKey(200, 20)
    _step(
        tree,
        netmap,
        enroll,
        exec_(t=20, proc=target, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]),
    )
    _enroll_via_dns(tree, netmap, enroll, target, t=21)

    stats: dict[int, tuple[int, int]] = {200: (1, 20)}
    scan_count = 0

    def list_pids() -> list[int]:
        nonlocal scan_count
        scan_count += 1
        new_pid = 200 + scan_count
        stats[new_pid] = (200, 20 + scan_count)
        return list(stats)

    calls: list[tuple[int, int]] = []
    cfg = _default_cfg(max_passes=3)
    freezer = _make_freezer(
        cfg,
        tmp_path / "frozen.json",
        send_signal=lambda pid, sig: calls.append((pid, sig)),
        read_stat=stats.get,
        list_pids=list_pids,
        own_pid=FAKE_SENSOR_PID,
    )

    res = freezer.freeze(target, tree, enroll)
    assert res.blocked is True
    assert 1 <= scan_count <= cfg.max_passes
    assert scan_count == cfg.max_passes


def test_start_time_checked_before_signal(tmp_path: Path) -> None:
    tree, netmap, enroll = _new_enrollment()
    start_ns = 1_700_000_000_000_000_000
    target = ProcKey(200, start_ns)
    _step(
        tree,
        netmap,
        enroll,
        exec_(t=start_ns, proc=target, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]),
    )
    _enroll_via_dns(tree, netmap, enroll, target, t=start_ns + 1)

    # PID 200 now has a start time 5 s later (> start_match_tolerance_ms=1000): reused PID.
    stats = {200: (1, start_ns + 5_000_000_000)}
    calls: list[tuple[int, int]] = []
    freezer = _make_freezer(
        _default_cfg(start_match_tolerance_ms=1000),
        tmp_path / "frozen.json",
        send_signal=lambda pid, sig: calls.append((pid, sig)),
        read_stat=stats.get,
        list_pids=lambda: list(stats),
        own_pid=FAKE_SENSOR_PID,
    )

    res = freezer.freeze(target, tree, enroll)
    assert calls == []
    assert res.blocked is False
    assert res.stopped == ()


def test_start_time_match_tolerates_clock_conversion(tmp_path: Path) -> None:
    tree, netmap, enroll = _new_enrollment()
    start_ns = 1_700_000_000_000_000_000
    target = ProcKey(200, start_ns)
    _step(
        tree,
        netmap,
        enroll,
        exec_(t=start_ns, proc=target, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]),
    )
    _enroll_via_dns(tree, netmap, enroll, target, t=start_ns + 1)

    # /proc start time is 400 ms off the ProcKey's start_ns (< start_match_tolerance_ms=1000):
    # clock-conversion jitter (E113), so it is still the same process and gets signalled.
    stats = {200: (1, start_ns + 400_000_000)}
    calls: list[tuple[int, int]] = []
    freezer = _make_freezer(
        _default_cfg(start_match_tolerance_ms=1000),
        tmp_path / "frozen.json",
        send_signal=lambda pid, sig: calls.append((pid, sig)),
        read_stat=stats.get,
        list_pids=lambda: list(stats),
        own_pid=FAKE_SENSOR_PID,
    )

    res = freezer.freeze(target, tree, enroll)
    assert calls == [(200, signal.SIGSTOP)]
    assert res.blocked is True
    assert res.stopped == (target,)


def test_never_signals_protected_processes(tmp_path: Path) -> None:
    cfg = _default_cfg(protect=frozenset({"init", "systemd", "sshd", "tmux"}))
    sensor_pid = 500

    # 1. Target is PID 1.
    tree1, netmap1, enroll1 = _new_enrollment()
    pid1 = ProcKey(1, 1)
    _step(tree1, netmap1, enroll1, exec_(t=1, proc=pid1, path="/usr/bin/python3", argv=["python3", "a.py"]))
    _enroll_via_dns(tree1, netmap1, enroll1, pid1, t=2)
    stats1 = {1: (0, 1), sensor_pid: (1, 50)}
    calls1: list[tuple[int, int]] = []
    res1 = _make_freezer(
        cfg,
        tmp_path / "frozen1.json",
        send_signal=lambda pid, sig: calls1.append((pid, sig)),
        read_stat=stats1.get,
        list_pids=lambda: list(stats1),
        own_pid=sensor_pid,
    ).freeze(pid1, tree1, enroll1)
    assert calls1 == []
    assert res1.blocked is False

    # 2. Target is the sensor's own PID.
    tree2, netmap2, enroll2 = _new_enrollment()
    sensor_key = ProcKey(sensor_pid, 50)
    _step(
        tree2,
        netmap2,
        enroll2,
        exec_(t=50, proc=sensor_key, path="/usr/bin/python3", argv=["python3", "sensor.py"]),
    )
    _enroll_via_dns(tree2, netmap2, enroll2, sensor_key, t=51)
    stats2 = {sensor_pid: (1, 50)}
    calls2: list[tuple[int, int]] = []
    res2 = _make_freezer(
        cfg,
        tmp_path / "frozen2.json",
        send_signal=lambda pid, sig: calls2.append((pid, sig)),
        read_stat=stats2.get,
        list_pids=lambda: list(stats2),
        own_pid=sensor_pid,
    ).freeze(sensor_key, tree2, enroll2)
    assert calls2 == []
    assert res2.blocked is False

    # 3. Target is an ancestor of the sensor.
    tree3, netmap3, enroll3 = _new_enrollment()
    ancestor = ProcKey(400, 40)
    _step(
        tree3,
        netmap3,
        enroll3,
        exec_(t=40, proc=ancestor, path="/usr/bin/python3", argv=["python3", "wrapper.py"]),
    )
    _enroll_via_dns(tree3, netmap3, enroll3, ancestor, t=41)
    _step(tree3, netmap3, enroll3, fork(t=50, parent=ancestor, child=sensor_key))
    _step(
        tree3,
        netmap3,
        enroll3,
        exec_(t=51, proc=sensor_key, path="/usr/bin/python3", argv=["python3", "sensor.py"]),
    )
    stats3 = {400: (1, 40), sensor_pid: (400, 50)}
    calls3: list[tuple[int, int]] = []
    res3 = _make_freezer(
        cfg,
        tmp_path / "frozen3.json",
        send_signal=lambda pid, sig: calls3.append((pid, sig)),
        read_stat=stats3.get,
        list_pids=lambda: list(stats3),
        own_pid=sensor_pid,
    ).freeze(ancestor, tree3, enroll3)
    assert calls3 == []
    assert res3.blocked is False

    # 4. Target has a protected identity ("sshd").
    tree4, netmap4, enroll4 = _new_enrollment()
    sshd = ProcKey(600, 60)
    _step(tree4, netmap4, enroll4, exec_(t=60, proc=sshd, path="/usr/sbin/sshd", argv=["sshd"]))
    _enroll_via_dns(tree4, netmap4, enroll4, sshd, t=61)
    stats4 = {600: (1, 60), sensor_pid: (1, 50)}
    calls4: list[tuple[int, int]] = []
    res4 = _make_freezer(
        cfg,
        tmp_path / "frozen4.json",
        send_signal=lambda pid, sig: calls4.append((pid, sig)),
        read_stat=stats4.get,
        list_pids=lambda: list(stats4),
        own_pid=sensor_pid,
    ).freeze(sshd, tree4, enroll4)
    assert calls4 == []
    assert res4.blocked is False


def test_freeze_is_idempotent_per_target(tmp_path: Path) -> None:
    tree, netmap, enroll = _new_enrollment()
    target = ProcKey(200, 20)
    c1 = ProcKey(201, 21)
    c2 = ProcKey(202, 22)

    _step(
        tree,
        netmap,
        enroll,
        exec_(t=20, proc=target, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]),
    )
    _enroll_via_dns(tree, netmap, enroll, target, t=21)
    _step(tree, netmap, enroll, fork(t=22, parent=target, child=c1))
    _step(tree, netmap, enroll, exec_(t=23, proc=c1, path="/usr/bin/cat", argv=["cat", "a"]))
    _step(tree, netmap, enroll, fork(t=24, parent=target, child=c2))
    _step(tree, netmap, enroll, exec_(t=25, proc=c2, path="/usr/bin/cat", argv=["cat", "b"]))

    stats = {200: (1, 20), 201: (200, 21), 202: (200, 22)}
    calls: list[tuple[int, int]] = []
    freezer = _make_freezer(
        _default_cfg(),
        tmp_path / "frozen.json",
        send_signal=lambda pid, sig: calls.append((pid, sig)),
        read_stat=stats.get,
        list_pids=lambda: list(stats),
        own_pid=FAKE_SENSOR_PID,
    )

    res1 = freezer.freeze(c1, tree, enroll)
    assert res1.target == target
    assert res1.blocked is True
    assert len(calls) == 3

    res2 = freezer.freeze(c2, tree, enroll)
    assert res2.target == target
    assert res2.blocked is True
    assert len(calls) == 3


def test_refreeze_after_external_thaw(tmp_path: Path) -> None:
    tree, netmap, enroll = _new_enrollment()
    target = ProcKey(200, 20)
    _step(
        tree,
        netmap,
        enroll,
        exec_(t=20, proc=target, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]),
    )
    _enroll_via_dns(tree, netmap, enroll, target, t=21)

    stats = {200: (1, 20)}
    state_path = tmp_path / "frozen.json"
    calls: list[tuple[int, int]] = []
    freezer1 = _make_freezer(
        _default_cfg(),
        state_path,
        send_signal=lambda pid, sig: calls.append((pid, sig)),
        read_stat=stats.get,
        list_pids=lambda: list(stats),
        own_pid=FAKE_SENSOR_PID,
    )
    freezer2 = _make_freezer(
        _default_cfg(),
        state_path,
        send_signal=lambda pid, sig: calls.append((pid, sig)),
        read_stat=stats.get,
        list_pids=lambda: list(stats),
        own_pid=FAKE_SENSOR_PID,
    )

    res1 = freezer1.freeze(target, tree, enroll)
    assert res1.blocked is True
    assert calls == [(200, signal.SIGSTOP)]

    thawed = freezer2.thaw_all()
    assert thawed == [target]
    assert calls == [(200, signal.SIGSTOP), (200, signal.SIGCONT)]

    res2 = freezer1.freeze(target, tree, enroll)
    assert res2.blocked is True
    assert res2.stopped == (target,)
    assert calls == [(200, signal.SIGSTOP), (200, signal.SIGCONT), (200, signal.SIGSTOP)]


def test_signal_failure_is_logged_not_raised(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    tree, netmap, enroll = _new_enrollment()
    target = ProcKey(200, 20)
    _step(
        tree,
        netmap,
        enroll,
        exec_(t=20, proc=target, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]),
    )
    _enroll_via_dns(tree, netmap, enroll, target, t=21)

    stats = {200: (1, 20)}

    def fail_signal(pid: int, sig: int) -> None:
        raise PermissionError(f"operation not permitted for pid {pid}")

    freezer = _make_freezer(
        _default_cfg(),
        tmp_path / "frozen.json",
        send_signal=fail_signal,
        read_stat=stats.get,
        list_pids=lambda: list(stats),
        own_pid=FAKE_SENSOR_PID,
    )

    with caplog.at_level(logging.WARNING):
        res = freezer.freeze(target, tree, enroll)

    assert res.blocked is False
    assert res.stopped == ()
    assert any(r.levelno >= logging.WARNING for r in caplog.records)


def test_state_file_lists_stopped_processes(tmp_path: Path) -> None:
    tree, netmap, enroll = _new_enrollment()
    target = ProcKey(200, 20)
    c1 = ProcKey(201, 21)
    c2 = ProcKey(202, 22)

    _step(
        tree,
        netmap,
        enroll,
        exec_(t=20, proc=target, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]),
    )
    _enroll_via_dns(tree, netmap, enroll, target, t=21)
    _step(tree, netmap, enroll, fork(t=22, parent=target, child=c1))
    _step(tree, netmap, enroll, exec_(t=23, proc=c1, path="/usr/bin/bash", argv=["bash"]))
    _step(tree, netmap, enroll, fork(t=24, parent=target, child=c2))
    _step(tree, netmap, enroll, exec_(t=25, proc=c2, path="/usr/bin/cat", argv=["cat", "x"]))

    stats = {200: (1, 20), 201: (200, 21), 202: (200, 22)}
    state_path = tmp_path / "frozen.json"
    freezer = _make_freezer(
        _default_cfg(),
        state_path,
        send_signal=lambda pid, sig: None,
        read_stat=stats.get,
        list_pids=lambda: list(stats),
        own_pid=FAKE_SENSOR_PID,
    )

    res = freezer.freeze(target, tree, enroll)
    assert res.blocked is True
    assert state_path.exists()

    data = json.loads(state_path.read_text(encoding="utf-8"))
    pairs = {(int(item[0]), int(item[1])) for item in data}
    assert pairs == {(200, 20), (201, 21), (202, 22)}


def test_thaw_all_continues_and_clears(tmp_path: Path) -> None:
    state_path = tmp_path / "frozen.json"
    state_path.write_text(json.dumps([[200, 20], [201, 21], [202, 22]]), encoding="utf-8")

    # PID 201 has been reused (start_time differs by 5 s > start_match_tolerance_ms=1000); 200 and 202 still match.
    stats = {
        200: (1, 20),
        201: (1, 21 + 5_000_000_000),
        202: (200, 22),
    }
    calls: list[tuple[int, int]] = []
    freezer = _make_freezer(
        _default_cfg(),
        state_path,
        send_signal=lambda pid, sig: calls.append((pid, sig)),
        read_stat=stats.get,
        list_pids=lambda: list(stats),
        own_pid=FAKE_SENSOR_PID,
    )

    thawed = freezer.thaw_all()
    assert set(calls) == {(200, signal.SIGCONT), (202, signal.SIGCONT)}
    assert len(calls) == 2
    assert set(thawed) == {ProcKey(200, 20), ProcKey(202, 22)}
    assert len(thawed) == 2
    assert not state_path.exists() or json.loads(state_path.read_text(encoding="utf-8")) == []
    assert freezer.thaw_all() == []


def test_thaw_keeps_entries_whose_sigcont_failed(tmp_path: Path) -> None:
    state_path = tmp_path / "frozen.json"
    state_path.write_text(json.dumps([[200, 20], [201, 21], [202, 22]]), encoding="utf-8")

    stats = {
        200: (1, 20),
        201: (1, 21),
        202: (200, 22),
    }
    calls: list[tuple[int, int]] = []

    def send_sig(pid: int, sig: int) -> None:
        if pid == 201:
            raise PermissionError(f"operation not permitted for pid {pid}")
        calls.append((pid, sig))

    freezer = _make_freezer(
        _default_cfg(),
        state_path,
        send_signal=send_sig,
        read_stat=stats.get,
        list_pids=lambda: list(stats),
        own_pid=FAKE_SENSOR_PID,
    )

    thawed = freezer.thaw_all()
    assert set(calls) == {(200, signal.SIGCONT), (202, signal.SIGCONT)}
    assert len(calls) == 2
    assert set(thawed) == {ProcKey(200, 20), ProcKey(202, 22)}
    assert len(thawed) == 2
    assert json.loads(state_path.read_text(encoding="utf-8")) == [[201, 21]]


def test_config_values_have_sources() -> None:
    from locard.response import ResponseConfig, load_response_config

    assert CONFIG_PATH.exists(), f"missing {CONFIG_PATH}"
    cfg = load_response_config(CONFIG_PATH)
    assert isinstance(cfg, ResponseConfig)
    assert load_response_config() == cfg
    assert cfg.freeze is False
    assert cfg.max_passes >= 1
    assert cfg.start_match_tolerance_ms == 1000
    assert len(cfg.protect) > 0

    raw = tomllib.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    for field in CONFIG_FIELDS:
        assert field in raw, f"response.toml: missing {field!r}"
        entry = raw[field]
        if isinstance(entry, dict):
            assert "value" in entry, f"{field}: missing 'value'"
            source = entry.get("source")
            assert isinstance(source, str) and source.strip(), f"{field}: missing or empty 'source'"
        elif isinstance(entry, list):
            assert entry, f"{field}: empty list"
            for item in entry:
                assert isinstance(item, dict), f"{field}: expected table items with 'source'"
                source = item.get("source")
                assert isinstance(source, str) and source.strip(), f"{field}: missing or empty 'source'"
        else:
            pytest.fail(f"{field}: expected a table with 'value' and 'source', got {type(entry).__name__}")


def _enrolled_target(
    tree: ProcessTree, netmap: NetMap, enroll: Enrollment, target: ProcKey
) -> None:
    _step(
        tree,
        netmap,
        enroll,
        exec_(t=20, proc=target, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]),
    )
    _enroll_via_dns(tree, netmap, enroll, target, t=21)


def test_freeze_warns_when_target_not_visible(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """T39c: target's /proc entry missing (other PID namespace) -> one WARNING, nothing signalled."""
    tree, netmap, enroll = _new_enrollment()
    target = ProcKey(200, 20)
    _enrolled_target(tree, netmap, enroll, target)

    calls: list[tuple[int, int]] = []
    freezer = _make_freezer(
        _default_cfg(),
        tmp_path / "frozen.json",
        send_signal=lambda pid, sig: calls.append((pid, sig)),
        read_stat=lambda pid: None,
        list_pids=lambda: [],
        own_pid=FAKE_SENSOR_PID,
    )

    with caplog.at_level(logging.WARNING):
        res = freezer.freeze(target, tree, enroll)

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    msg = warnings[0].getMessage()
    assert str(target.pid) in msg
    assert "EDR_PID_MODE" in msg
    assert res.blocked is False
    assert calls == []


def test_vanished_descendant_does_not_warn(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """T39c: a descendant that already exited is normal and stays silent."""
    tree, netmap, enroll = _new_enrollment()
    target = ProcKey(200, 20)
    child = ProcKey(201, 21)
    _enrolled_target(tree, netmap, enroll, target)
    _step(tree, netmap, enroll, fork(t=22, parent=target, child=child))
    _step(tree, netmap, enroll, exec_(t=23, proc=child, path="/usr/bin/bash", argv=["bash"]))

    stats = {200: (1, 20)}  # child 201 has no /proc entry any more
    calls: list[tuple[int, int]] = []
    freezer = _make_freezer(
        _default_cfg(),
        tmp_path / "frozen.json",
        send_signal=lambda pid, sig: calls.append((pid, sig)),
        read_stat=stats.get,
        list_pids=lambda: list(stats),
        own_pid=FAKE_SENSOR_PID,
    )

    with caplog.at_level(logging.WARNING):
        res = freezer.freeze(target, tree, enroll)

    assert res.blocked is True
    assert calls == [(target.pid, signal.SIGSTOP)]
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []


# --- T68: freeze must work for keys from either start-time base (E106, E113) -------------------

_T68_BTIME_S = 1_700_000_000
_T68_TICKS = 123_456


def _t68_fake_proc(root: Path, pid: int, ticks: int) -> None:
    """Write a minimal fake /proc: ``stat`` (btime) and ``<pid>/stat`` (starttime in ticks)."""
    import os

    root.mkdir(parents=True, exist_ok=True)
    (root / "stat").write_text(f"cpu  1 2 3\nbtime {_T68_BTIME_S}\n", encoding="utf-8")
    (root / str(pid)).mkdir()
    # Fields after "(comm)": state, ppid, then 17 filler fields, then starttime (index 19).
    after = ["S", "1"] + ["0"] * 17 + [str(ticks)] + ["0"] * 5
    assert os.sysconf("SC_CLK_TCK") > 0
    (root / str(pid) / "stat").write_text(f"{pid} (node) {' '.join(after)}\n", encoding="utf-8")


def _t68_freeze(tmp_path: Path, key_start_ns: int, ticks: int = _T68_TICKS):
    import functools
    import os

    from locard.response import list_pids, read_stat

    proc = tmp_path / "proc"
    _t68_fake_proc(proc, 200, ticks)
    tree, netmap, enroll = _new_enrollment()
    target = ProcKey(200, key_start_ns)
    _enrolled_target(tree, netmap, enroll, target)
    calls: list[tuple[int, int]] = []
    freezer = _make_freezer(
        _default_cfg(),
        tmp_path / "frozen.json",
        send_signal=lambda pid, sig: calls.append((pid, sig)),
        read_stat=functools.partial(read_stat, proc_root=proc),
        list_pids=functools.partial(list_pids, proc_root=proc),
        own_pid=FAKE_SENSOR_PID,
    )
    return freezer.freeze(target, tree, enroll), calls, os.sysconf("SC_CLK_TCK")


def test_freeze_accepts_boot_relative_key(tmp_path: Path) -> None:
    """/proc mode keys are ticks * (1e9 // CLK_TCK): since boot, as procsource builds them."""
    import os

    ns_per_tick = 1_000_000_000 // os.sysconf("SC_CLK_TCK")
    res, calls, _ = _t68_freeze(tmp_path, _T68_TICKS * ns_per_tick)
    assert calls == [(200, signal.SIGSTOP)]
    assert res.blocked is True


def test_freeze_accepts_epoch_key(tmp_path: Path) -> None:
    """Tracee keys are nanoseconds since 1970: btime + ticks (unchanged behaviour)."""
    import os

    clk = os.sysconf("SC_CLK_TCK")
    key = _T68_BTIME_S * 1_000_000_000 + (_T68_TICKS * 1_000_000_000) // clk
    res, calls, _ = _t68_freeze(tmp_path, key)
    assert calls == [(200, signal.SIGSTOP)]
    assert res.blocked is True


@pytest.mark.parametrize("base", ["boot", "epoch"])
def test_freeze_refuses_reused_pid_in_both_bases(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, base: str
) -> None:
    """A key 10 s away from the live process (> 1 s tolerance) in either base is a reused PID."""
    import os

    clk = os.sysconf("SC_CLK_TCK")
    other_ticks = _T68_TICKS + 10 * clk
    key = other_ticks * (1_000_000_000 // clk)
    if base == "epoch":
        key += _T68_BTIME_S * 1_000_000_000
    with caplog.at_level(logging.INFO):
        res, calls, _ = _t68_freeze(tmp_path, key)
    assert calls == []
    assert res.blocked is False
    assert any("mismatch" in r.getMessage() for r in caplog.records)


# --- T74 (Astra #7): the rescan must honour protection decisions and both start bases ---------

_T74_EPOCH_BASE = 1_700_000_000 * 1_000_000_000  # btime-like offset; keeps epoch >> boot values


def _t74_boot(pid: int) -> int:
    """Boot-relative start in ns, as procsource builds /proc-mode keys (T68)."""
    return pid * 100_000_000


def _t74_stat(ppid: int, pid: int) -> tuple[int, int, int]:
    """What response.read_stat returns: (ppid, epoch start, boot start) for the same process."""
    return ppid, _T74_EPOCH_BASE + _t74_boot(pid), _t74_boot(pid)


def _t74_proc_tree() -> tuple[ProcessTree, NetMap, Enrollment, ProcKey]:
    tree, netmap, enroll = _new_enrollment()
    target = ProcKey(200, _t74_boot(200))
    _enrolled_target(tree, netmap, enroll, target)
    return tree, netmap, enroll, target


def _t74_freezer(tmp_path: Path, stats: dict[int, tuple[int, int, int]]):
    calls: list[tuple[int, int]] = []
    freezer = _make_freezer(
        _default_cfg(protect=frozenset({"init", "systemd", "sshd", "tmux"})),
        tmp_path / "frozen.json",
        send_signal=lambda pid, sig: calls.append((pid, sig)),
        read_stat=stats.get,
        list_pids=lambda: list(stats),
        own_pid=FAKE_SENSOR_PID,
    )
    return freezer, calls


def test_rescan_does_not_stop_child_protected_in_first_pass(tmp_path: Path) -> None:
    tree, netmap, enroll, target = _t74_proc_tree()
    tmux = ProcKey(201, _t74_boot(201))
    _step(tree, netmap, enroll, fork(t=30, parent=target, child=tmux))
    _step(tree, netmap, enroll, exec_(t=31, proc=tmux, path="/usr/bin/tmux", argv=["tmux"]))
    assert tree.get(tmux).identity == "tmux"

    stats = {200: _t74_stat(1, 200), 201: _t74_stat(200, 201)}
    freezer, calls = _t74_freezer(tmp_path, stats)

    res = freezer.freeze(target, tree, enroll)
    assert (200, signal.SIGSTOP) in calls
    assert 201 not in {pid for pid, _ in calls}
    assert tmux not in res.stopped


def test_rescan_resolves_new_child_by_boot_start(tmp_path: Path) -> None:
    tree, netmap, enroll, target = _t74_proc_tree()
    # tmux is in the tree (boot-start key, protected identity) but not as a child of the target,
    # so only the /proc rescan (which sees ppid 200) can reach it.
    other = ProcKey(50, _t74_boot(50))
    _step(tree, netmap, enroll, exec_(t=5, proc=other, path="/usr/bin/bash", argv=["bash"]))
    tmux = ProcKey(201, _t74_boot(201))
    _step(tree, netmap, enroll, fork(t=30, parent=other, child=tmux))
    _step(tree, netmap, enroll, exec_(t=31, proc=tmux, path="/usr/bin/tmux", argv=["tmux"]))
    assert tree.get(tmux).identity == "tmux"
    assert tmux not in tree.get(target).children

    stats = {200: _t74_stat(1, 200), 201: _t74_stat(200, 201)}
    freezer, calls = _t74_freezer(tmp_path, stats)

    res = freezer.freeze(target, tree, enroll)
    assert [pid for pid, _ in calls] == [200]
    assert tmux not in res.stopped


def test_rescan_still_stops_unknown_new_child(tmp_path: Path) -> None:
    """Regression guard: a child forked after the snapshot (not in the tree) is still stopped."""
    tree, netmap, enroll, target = _t74_proc_tree()
    stats = {200: _t74_stat(1, 200), 202: _t74_stat(200, 202)}
    freezer, calls = _t74_freezer(tmp_path, stats)

    res = freezer.freeze(target, tree, enroll)
    assert (202, signal.SIGSTOP) in calls
    assert ProcKey(202, _T74_EPOCH_BASE + _t74_boot(202)) in res.stopped


# --- P11: freeze writes the ledger before it stops --------------------------------------------

_P11_TARGET = ProcKey(200, 20)
_P11_CHILD = ProcKey(201, 21)  # in the tree, child of the target
_P11_FOUND = ProcKey(202, 22)  # only visible to the /proc rescan (not in the tree)


def _p11_scenario(
    state_path: Path,
    *,
    with_rescan_find: bool = True,
    child_start_mismatch: bool = False,
) -> tuple[Any, Any, Any, Any, list[tuple[int, int]]]:
    """Return (freezer, tree, enroll, stats, signal-call log). Signals are fakes; nothing real is sent."""
    tree, netmap, enroll = _new_enrollment()
    _step(
        tree,
        netmap,
        enroll,
        exec_(t=20, proc=_P11_TARGET, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]),
    )
    _enroll_via_dns(tree, netmap, enroll, _P11_TARGET, t=21)
    _step(tree, netmap, enroll, fork(t=22, parent=_P11_TARGET, child=_P11_CHILD))
    _step(tree, netmap, enroll, exec_(t=23, proc=_P11_CHILD, path="/usr/bin/bash", argv=["bash"]))

    child_start = 21 + (5_000_000_000 if child_start_mismatch else 0)
    # A reused PID: its parent is outside the target's subtree, so the rescan cannot pick it up
    # under its new start time either.
    child_ppid = 999 if child_start_mismatch else 200
    stats: dict[int, tuple[int, int]] = {200: (1, 20), 201: (child_ppid, child_start)}
    if with_rescan_find:
        stats[202] = (201, 22)
    calls: list[tuple[int, int]] = []
    freezer = _make_freezer(
        _default_cfg(),
        state_path,
        send_signal=lambda pid, sig: calls.append((pid, sig)),
        read_stat=stats.get,
        list_pids=lambda: list(stats),
        own_pid=FAKE_SENSOR_PID,
    )
    return freezer, tree, enroll, stats, calls


def _p11_ledger(state_path: Path) -> set[tuple[int, int]]:
    return {(int(p), int(s)) for p, s in json.loads(state_path.read_text(encoding="utf-8"))}


def _p11_fail_writes_from(monkeypatch: pytest.MonkeyPatch, first_failing_call: int) -> list[int]:
    """Make Freezer._write_state raise OSError from its Nth call on (1-based).

    Monkeypatching the writer is the simplest way to fail one specific write: the real one is
    atomic (temp file + os.replace), so a read-only directory would fail the first write too.
    """
    from locard.response import Freezer

    real = Freezer._write_state
    count = [0]

    def flaky(self: Any, entries: Any) -> None:
        count[0] += 1
        if count[0] >= first_failing_call:
            raise OSError("disk full (test)")
        real(self, entries)

    monkeypatch.setattr(Freezer, "_write_state", flaky)
    return count


# P11 item 1
def test_unwritable_state_path_sends_no_signal(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    blocker = tmp_path / "state"
    blocker.write_text("i am a file, not a directory", encoding="utf-8")
    freezer, tree, enroll, _, calls = _p11_scenario(blocker / "frozen.json")

    with caplog.at_level(logging.WARNING):
        res = freezer.freeze(_P11_TARGET, tree, enroll)

    assert calls == []
    assert res.blocked is False
    assert res.stopped == ()
    assert any(r.levelno >= logging.WARNING for r in caplog.records)


# P11 item 2
def test_ledger_holds_each_key_before_its_sigstop(tmp_path: Path) -> None:
    state_path = tmp_path / "frozen.json"
    freezer, tree, enroll, stats, _ = _p11_scenario(state_path)
    seen_at_stop: dict[int, bool] = {}

    def send(pid: int, sig: int) -> None:
        if sig == signal.SIGSTOP:
            # Read the file from disk at the moment the signal goes out.
            ledger_pids = {p for p, _ in _p11_ledger(state_path)} if state_path.exists() else set()
            seen_at_stop[pid] = pid in ledger_pids

    freezer._send_signal = send
    res = freezer.freeze(_P11_TARGET, tree, enroll)

    assert res.blocked is True
    assert set(seen_at_stop) == {200, 201, 202}  # target, tree descendant, rescan find
    assert seen_at_stop == {200: True, 201: True, 202: True}


# P11 item 3
def test_rescan_write_failure_stops_there_and_returns_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / "frozen.json"
    freezer, tree, enroll, _, calls = _p11_scenario(state_path)
    _p11_fail_writes_from(monkeypatch, 2)  # write 1 (plan) works, write 2 (rescan find) fails

    res = freezer.freeze(_P11_TARGET, tree, enroll)

    assert res.blocked is True
    assert set(res.stopped) == {_P11_TARGET, _P11_CHILD}
    assert {pid for pid, _ in calls} == {200, 201}  # the rescan candidate 202 got no SIGSTOP
    assert {(200, 20), (201, 21)} <= _p11_ledger(state_path)


# P11 item 4
def test_ledger_drops_planned_keys_that_were_not_stopped(tmp_path: Path) -> None:
    state_path = tmp_path / "frozen.json"
    freezer, tree, enroll, _, calls = _p11_scenario(
        state_path, with_rescan_find=False, child_start_mismatch=True
    )

    res = freezer.freeze(_P11_TARGET, tree, enroll)

    assert res.blocked is True
    assert res.stopped == (_P11_TARGET,)
    assert [pid for pid, _ in calls] == [200]
    assert _p11_ledger(state_path) == {(200, 20)}  # (201, 21) was planned but not stopped


# P11 item 5
def test_prune_write_failure_still_returns_stopped_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / "frozen.json"
    freezer, tree, enroll, _, _ = _p11_scenario(state_path)
    _p11_fail_writes_from(monkeypatch, 3)  # plan and rescan-find writes work, the final prune fails

    res = freezer.freeze(_P11_TARGET, tree, enroll)

    assert res.blocked is True
    assert set(res.stopped) == {_P11_TARGET, _P11_CHILD, _P11_FOUND}
    assert {(200, 20), (201, 21), (202, 22)} <= _p11_ledger(state_path)


# P11 item 6
@pytest.mark.parametrize("failure", ["unwritable", "rescan_write", "prune_write"])
def test_thaw_continues_every_pid_that_was_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    if failure == "unwritable":
        (tmp_path / "state").write_text("a file", encoding="utf-8")
        state_path = tmp_path / "state" / "frozen.json"
    else:
        state_path = tmp_path / "frozen.json"
    freezer, tree, enroll, _, calls = _p11_scenario(state_path)

    with monkeypatch.context() as m:
        if failure != "unwritable":
            _p11_fail_writes_from(m, 2 if failure == "rescan_write" else 3)
        freezer.freeze(_P11_TARGET, tree, enroll)  # writer is restored when this block ends

    stopped_pids = {pid for pid, sig in calls if sig == signal.SIGSTOP}
    calls.clear()
    freezer.thaw_all()

    assert {pid for pid, sig in calls if sig == signal.SIGCONT} == stopped_pids


# P11 item 7
def test_existing_ledger_entries_survive_a_new_freeze(tmp_path: Path) -> None:
    state_path = tmp_path / "frozen.json"
    state_path.write_text(json.dumps([[500, 50]]), encoding="utf-8")  # key A, another freeze
    freezer, tree, enroll, _, _ = _p11_scenario(state_path)

    res = freezer.freeze(_P11_TARGET, tree, enroll)

    assert res.blocked is True
    ledger = _p11_ledger(state_path)
    assert (500, 50) in ledger
    assert {(200, 20), (201, 21), (202, 22)} <= ledger


# P11 item 8
@pytest.mark.parametrize("content", [b"garbage", b'{"200": 20}'], ids=["garbage", "json-object"])
def test_unreadable_ledger_blocks_freeze_and_is_not_overwritten(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, content: bytes
) -> None:
    state_path = tmp_path / "frozen.json"
    state_path.write_bytes(content)
    freezer, tree, enroll, _, calls = _p11_scenario(state_path)

    with caplog.at_level(logging.WARNING):
        res = freezer.freeze(_P11_TARGET, tree, enroll)

    assert calls == []
    assert res.blocked is False
    assert any(r.levelno >= logging.WARNING for r in caplog.records)
    assert state_path.read_bytes() == content


# P11 item 8
@pytest.mark.parametrize("content", [b"garbage", b'{"200": 20}'], ids=["garbage", "json-object"])
def test_thaw_leaves_unreadable_ledger_untouched(tmp_path: Path, content: bytes) -> None:
    state_path = tmp_path / "frozen.json"
    state_path.write_bytes(content)
    freezer, _, _, _, calls = _p11_scenario(state_path)

    assert freezer.thaw_all() == []
    assert calls == []
    assert state_path.read_bytes() == content


# P11 item 9
def test_missing_ledger_file_still_freezes_normally(tmp_path: Path) -> None:
    state_path = tmp_path / "frozen.json"
    assert not state_path.exists()
    freezer, tree, enroll, _, calls = _p11_scenario(state_path)

    res = freezer.freeze(_P11_TARGET, tree, enroll)

    assert res.blocked is True
    assert set(res.stopped) == {_P11_TARGET, _P11_CHILD, _P11_FOUND}
    assert {pid for pid, _ in calls} == {200, 201, 202}
    assert _p11_ledger(state_path) == {(200, 20), (201, 21), (202, 22)}


# W3 item 2: FreezeResult.outcome, one value per freeze path (card W0/W3)
def _w3_assert(res: Any, outcome: str) -> None:
    assert res.outcome == outcome
    assert res.blocked is (outcome in {"blocked", "blocked_partial"})


def test_outcome_blocked_when_every_process_is_stopped(tmp_path: Path) -> None:
    freezer, tree, enroll, _, _ = _p11_scenario(tmp_path / "frozen.json")
    _w3_assert(freezer.freeze(_P11_TARGET, tree, enroll), "blocked")


def test_outcome_blocked_when_prune_write_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    freezer, tree, enroll, _, _ = _p11_scenario(tmp_path / "frozen.json")
    _p11_fail_writes_from(monkeypatch, 3)  # P11 rule 3: a failed prune still counts as fully stopped
    _w3_assert(freezer.freeze(_P11_TARGET, tree, enroll), "blocked")


def test_outcome_blocked_when_target_is_already_frozen(tmp_path: Path) -> None:
    state_path = tmp_path / "frozen.json"
    state_path.write_text(json.dumps([[200, 20]]), encoding="utf-8")
    freezer, tree, enroll, _, _ = _p11_scenario(state_path)
    _w3_assert(freezer.freeze(_P11_TARGET, tree, enroll), "blocked")


def test_outcome_blocked_partial_when_rescan_write_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    freezer, tree, enroll, _, _ = _p11_scenario(tmp_path / "frozen.json")
    _p11_fail_writes_from(monkeypatch, 2)  # P11 rule 2
    _w3_assert(freezer.freeze(_P11_TARGET, tree, enroll), "blocked_partial")


def test_outcome_block_refused_for_protected_target(tmp_path: Path) -> None:
    freezer, tree, enroll, _, calls = _p11_scenario(tmp_path / "frozen.json")
    freezer._own_pid = _P11_TARGET.pid  # the sensor's own PID is protected
    _w3_assert(freezer.freeze(_P11_TARGET, tree, enroll), "block_refused")
    assert calls == []


@pytest.mark.parametrize("content", [b"garbage", b'{"200": 20}'], ids=["garbage", "json-object"])
def test_outcome_block_refused_for_unreadable_ledger(tmp_path: Path, content: bytes) -> None:
    state_path = tmp_path / "frozen.json"
    state_path.write_bytes(content)
    freezer, tree, enroll, _, _ = _p11_scenario(state_path)
    _w3_assert(freezer.freeze(_P11_TARGET, tree, enroll), "block_refused")


def test_outcome_block_failed_when_write_ahead_fails(tmp_path: Path) -> None:
    blocker = tmp_path / "state"
    blocker.write_text("a file, not a directory", encoding="utf-8")
    freezer, tree, enroll, _, calls = _p11_scenario(blocker / "frozen.json")
    _w3_assert(freezer.freeze(_P11_TARGET, tree, enroll), "block_failed")
    assert calls == []


def test_outcome_block_failed_when_target_is_gone(tmp_path: Path) -> None:
    freezer, tree, enroll, stats, calls = _p11_scenario(tmp_path / "frozen.json")
    del stats[200]  # no /proc entry: the target exited or is in another PID namespace
    _w3_assert(freezer.freeze(_P11_TARGET, tree, enroll), "block_failed")
    assert calls == []
