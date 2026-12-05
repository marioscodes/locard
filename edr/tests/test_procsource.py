"""Tests for locard.procsource (T30 card in docs/TASKS.md, E79, E88, E100, E101)."""

from __future__ import annotations

import json
import logging
import os
import shutil
import socket
import struct
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from locard.enroll import Enrollment, Signal, load_ai_signal_rules
from locard.events import AnyEvent, Connect, Exec, Exit, FileOpen, Fork, ProcKey
from locard.netmap import NetMap
from locard.pipeline import Pipeline
from locard.sources import SourceStats
from locard.tree import ProcessTree
from tests.factories import connect, dns_answer, exec_, fork, open_

_TCP_HEADER = (
    "  sl  local_address rem_address   st tx_queue rx_queue "
    "tr tm->when retrnsmt   uid  timeout inode\n"
)
_TCP6_HEADER = (
    "  sl  local_address                         remote_address                        "
    "st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
)


class _StopPolls(Exception):
    """Marker exception raised by the fake sleep callback to stop the infinite poll loop."""


# Where the fake clock starts (seconds since 1970). Poll k happens at this plus the sleeps so far.
_CLOCK_START = 1_700_000_000.0


class _FakeClock:
    def __init__(self, start: float = _CLOCK_START) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _proc_source(*args: Any, **kwargs: Any) -> Any:
    from locard.procsource import proc_source

    return proc_source(*args, **kwargs)


def _hex_ipv4_port(ip: str, port: int) -> str:
    """Format IPv4:port the way Linux /proc/net/tcp prints struct in_addr on this host."""
    packed = struct.unpack("=I", socket.inet_aton(ip))[0]
    return f"{packed:08X}:{port:04X}"


def _tcp_line(
    slot: int,
    local_ip: str,
    local_port: int,
    remote_ip: str,
    remote_port: int,
    state_hex: str,
    inode: int,
    uid: int = 1000,
) -> str:
    local_ep = _hex_ipv4_port(local_ip, local_port)
    remote_ep = _hex_ipv4_port(remote_ip, remote_port)
    return (
        f"{slot:4d}: {local_ep} {remote_ep} {state_hex} "
        f"00000000:00000000 00:00000000 00000000 {uid:5d}        0 {inode} "
        "1 0000000000000000 20 4 30 10 -1\n"
    )


def _replace_symlink(link_path: Path, target: str) -> None:
    if link_path.is_symlink() or link_path.exists():
        link_path.unlink()
    os.symlink(target, link_path)


def _write_stat(
    pid_dir: Path,
    pid: int,
    comm: str,
    ppid: int,
    starttime: int,
    state: str = "S",
) -> None:
    fields = (
        [str(pid), f"({comm[:15]})", state, str(ppid)]
        + ["0"] * 17
        + [str(starttime)]
        + ["0"] * 30
    )
    (pid_dir / "stat").write_text(" ".join(fields) + "\n", encoding="utf-8")


def _write_proc_entry(
    proc_root: Path,
    pid: int,
    *,
    ppid: int,
    starttime: int,
    comm: str,
    argv: list[str],
    exe: str,
    cwd: str = "/work",
    uid: int = 1000,
    state: str = "S",
    fds: dict[int, str] | None = None,
    fd_flags: dict[int, int] | None = None,
    tcp_lines: tuple[str, ...] = (),
) -> Path:
    pid_dir = proc_root / str(pid)
    fd_dir = pid_dir / "fd"
    fdinfo_dir = pid_dir / "fdinfo"
    net_dir = pid_dir / "net"
    fd_dir.mkdir(parents=True, exist_ok=True)
    fdinfo_dir.mkdir(parents=True, exist_ok=True)
    net_dir.mkdir(parents=True, exist_ok=True)

    _write_stat(pid_dir, pid, comm, ppid, starttime, state=state)
    (pid_dir / "comm").write_text(f"{comm[:15]}\n", encoding="utf-8")
    (pid_dir / "cmdline").write_bytes(
        b"\x00".join(arg.encode("utf-8") for arg in argv) + b"\x00"
    )
    (pid_dir / "status").write_text(
        f"Name:\t{comm[:15]}\nPid:\t{pid}\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n",
        encoding="utf-8",
    )
    _replace_symlink(pid_dir / "exe", exe)
    _replace_symlink(pid_dir / "cwd", cwd)

    fd_map = {0: "/dev/null", 1: "/dev/null", 2: "/dev/null"} if fds is None else fds
    flags_map = fd_flags or {}
    for fd_num, target in fd_map.items():
        _replace_symlink(fd_dir / str(fd_num), target)
        oct_flags = flags_map.get(fd_num, 0o100000)
        (fdinfo_dir / str(fd_num)).write_text(
            f"pos:\t0\nflags:\t0{oct_flags:o}\nmnt_id:\t29\n",
            encoding="utf-8",
        )

    tcp_text = _TCP_HEADER + "".join(tcp_lines)
    (net_dir / "tcp").write_text(tcp_text, encoding="utf-8")
    (net_dir / "tcp6").write_text(_TCP6_HEADER, encoding="utf-8")

    root_net = proc_root / "net"
    root_net.mkdir(exist_ok=True)
    (root_net / "tcp").write_text(tcp_text, encoding="utf-8")
    (root_net / "tcp6").write_text(_TCP6_HEADER, encoding="utf-8")
    return pid_dir


def _run_polls(
    proc_root: Path,
    *,
    min_gap_s: float = 0.1,
    max_gap_s: float = 0.8,
    stop_after_sleeps: int,
    on_sleep: dict[int, Callable[[], None]] | None = None,
    stats: SourceStats | None = None,
    **source_kwargs: Any,
) -> tuple[list[list[AnyEvent]], list[float]]:
    """Drive proc_source for ``stop_after_sleeps`` polls, grouping events by poll index.

    ``source_kwargs`` go to ``proc_source`` unchanged (``canary_watch``, ``own_pid``).
    """
    clock = _FakeClock()
    sleeps: list[float] = []
    polls: list[list[AnyEvent]] = [[] for _ in range(stop_after_sleeps)]
    callbacks = on_sleep or {}

    def fake_sleep(dt: float) -> None:
        poll_idx = len(sleeps)
        sleeps.append(dt)
        clock.advance(dt)
        cb = callbacks.get(poll_idx)
        if cb is not None:
            cb()
        if len(sleeps) >= stop_after_sleeps:
            raise _StopPolls

    extra: dict[str, Any] = dict(source_kwargs)
    if stats is not None:
        extra["stats"] = stats
    src = _proc_source(
        proc_root,
        min_gap_s=min_gap_s,
        max_gap_s=max_gap_s,
        clock=clock,
        sleep=fake_sleep,
        **extra,
    )
    try:
        for ev in src:
            if ev is not None:
                polls[len(sleeps)].append(ev)
    except _StopPolls:
        pass
    return polls, sleeps


def test_new_process_gives_fork_and_exec(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _write_proc_entry(
        proc_root,
        100,
        ppid=1,
        starttime=1000,
        comm="bash",
        argv=["/bin/bash"],
        exe="/bin/bash",
    )

    def add_child() -> None:
        _write_proc_entry(
            proc_root,
            200,
            ppid=100,
            starttime=2000,
            comm="python3",
            argv=["/usr/bin/python3", "sim.py"],
            exe="/usr/bin/python3",
        )

    polls, _ = _run_polls(proc_root, stop_after_sleeps=2, on_sleep={0: add_child})
    poll2 = polls[1]
    assert len(poll2) == 2
    fork_ev, exec_ev = poll2
    assert isinstance(fork_ev, Fork)
    assert isinstance(exec_ev, Exec)
    assert fork_ev.parent_pid == 100
    assert fork_ev.child_pid == 200
    assert not fork_ev.is_thread
    assert exec_ev.pid == 200
    assert exec_ev.argv == ("/usr/bin/python3", "sim.py")
    assert ProcKey(exec_ev.pid, exec_ev.thread_start_ns) == fork_ev.child


def test_pid_reuse_is_a_new_process(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _write_proc_entry(
        proc_root,
        100,
        ppid=1,
        starttime=1000,
        comm="bash",
        argv=["/bin/bash"],
        exe="/bin/bash",
    )
    _write_proc_entry(
        proc_root,
        200,
        ppid=100,
        starttime=2000,
        comm="sleep",
        argv=["/bin/sleep", "1"],
        exe="/bin/sleep",
    )

    def remove_200() -> None:
        shutil.rmtree(proc_root / "200")

    def respawn_200() -> None:
        _write_proc_entry(
            proc_root,
            200,
            ppid=100,
            starttime=5000,
            comm="cat",
            argv=["/bin/cat", "a.txt"],
            exe="/bin/cat",
        )

    polls, _ = _run_polls(
        proc_root,
        stop_after_sleeps=3,
        on_sleep={0: remove_200, 1: respawn_200},
    )

    exits = [e for e in polls[1] if isinstance(e, Exit)]
    assert len(exits) == 1
    assert exits[0].pid == 200
    assert exits[0].process_exit is True
    old_key = ProcKey(exits[0].pid, exits[0].thread_start_ns)

    assert len(polls[2]) == 2
    fork_ev, exec_ev = polls[2]
    assert isinstance(fork_ev, Fork)
    assert isinstance(exec_ev, Exec)
    assert fork_ev.child_pid == 200
    assert fork_ev.child != old_key
    assert ProcKey(exec_ev.pid, exec_ev.thread_start_ns) == fork_ev.child
    assert exec_ev.argv == ("/bin/cat", "a.txt")


def test_exec_in_place_detected(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _write_proc_entry(
        proc_root,
        200,
        ppid=100,
        starttime=2000,
        comm="sh",
        argv=["/bin/sh"],
        exe="/bin/sh",
    )

    def exec_python() -> None:
        _write_proc_entry(
            proc_root,
            200,
            ppid=100,
            starttime=2000,
            comm="python3",
            argv=["/usr/bin/python3", "agent.py"],
            exe="/usr/bin/python3",
        )

    polls, _ = _run_polls(proc_root, stop_after_sleeps=2, on_sleep={0: exec_python})
    poll2 = polls[1]
    assert not any(isinstance(e, Fork) for e in poll2)
    execs = [e for e in poll2 if isinstance(e, Exec)]
    assert len(execs) == 1
    assert execs[0].pid == 200
    assert execs[0].pathname == "/usr/bin/python3"
    assert execs[0].argv == ("/usr/bin/python3", "agent.py")


def test_new_file_fd_gives_file_open(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    pid_dir = _write_proc_entry(
        proc_root,
        200,
        ppid=100,
        starttime=2000,
        comm="python3",
        argv=["/usr/bin/python3", "agent.py"],
        exe="/usr/bin/python3",
    )

    def open_file() -> None:
        _replace_symlink(pid_dir / "fd" / "5", "/work/customers.csv")

    def exit_proc() -> None:
        shutil.rmtree(pid_dir)

    polls, _ = _run_polls(
        proc_root,
        stop_after_sleeps=3,
        on_sleep={0: open_file, 1: exit_proc},
    )

    opens = [e for e in polls[1] if isinstance(e, FileOpen)]
    assert len(opens) == 1
    assert opens[0].pathname == "/work/customers.csv"
    assert opens[0].pid == 200

    exits = [e for e in polls[2] if isinstance(e, Exit)]
    assert len(exits) == 1
    assert ProcKey(opens[0].pid, opens[0].thread_start_ns) == ProcKey(
        exits[0].pid, exits[0].thread_start_ns
    )


def test_socket_fd_gives_connect(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    pid_dir = _write_proc_entry(
        proc_root,
        200,
        ppid=100,
        starttime=2000,
        comm="python3",
        argv=["/usr/bin/python3", "agent.py"],
        exe="/usr/bin/python3",
    )

    def open_socket() -> None:
        _replace_symlink(pid_dir / "fd" / "6", "socket:[999]")
        tcp_text = _TCP_HEADER + _tcp_line(
            0, "172.18.0.2", 40000, "10.0.0.5", 443, "01", inode=999
        )
        (pid_dir / "net" / "tcp").write_text(tcp_text, encoding="utf-8")
        (proc_root / "net" / "tcp").write_text(tcp_text, encoding="utf-8")

    def exit_proc() -> None:
        shutil.rmtree(pid_dir)

    polls, _ = _run_polls(
        proc_root,
        stop_after_sleeps=3,
        on_sleep={0: open_socket, 1: exit_proc},
    )

    connects = [e for e in polls[1] if isinstance(e, Connect)]
    assert len(connects) == 1
    assert connects[0].family == "AF_INET"
    assert connects[0].addr == "10.0.0.5"
    assert connects[0].port == 443
    assert connects[0].pid == 200

    exits = [e for e in polls[2] if isinstance(e, Exit)]
    assert len(exits) == 1
    assert ProcKey(connects[0].pid, connects[0].thread_start_ns) == ProcKey(
        exits[0].pid, exits[0].thread_start_ns
    )


def test_gap_grows_when_idle_and_resets_on_change(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()

    def spawn_process() -> None:
        _write_proc_entry(
            proc_root,
            200,
            ppid=1,
            starttime=2000,
            comm="python3",
            argv=["/usr/bin/python3", "agent.py"],
            exe="/usr/bin/python3",
        )

    polls, sleeps = _run_polls(
        proc_root,
        min_gap_s=0.1,
        max_gap_s=0.3,
        stop_after_sleeps=4,
        on_sleep={2: spawn_process},
    )

    assert len(polls[3]) >= 1
    assert sleeps == pytest.approx([0.1, 0.2, 0.3, 0.1])


def test_unreadable_proc_entry_is_skipped(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _write_proc_entry(
        proc_root,
        100,
        ppid=1,
        starttime=1000,
        comm="bash",
        argv=["/bin/bash"],
        exe="/bin/bash",
    )
    pid_200 = _write_proc_entry(
        proc_root,
        200,
        ppid=100,
        starttime=2000,
        comm="python3",
        argv=["/usr/bin/python3", "sim.py"],
        exe="/usr/bin/python3",
    )
    fd_dir = pid_200 / "fd"
    fd_dir.chmod(0o000)

    def spawn_300() -> None:
        _write_proc_entry(
            proc_root,
            300,
            ppid=100,
            starttime=3000,
            comm="cat",
            argv=["/bin/cat", "ok.txt"],
            exe="/bin/cat",
        )

    stats = SourceStats()
    try:
        polls, _ = _run_polls(
            proc_root,
            stop_after_sleeps=2,
            on_sleep={0: spawn_300},
            stats=stats,
        )
    finally:
        fd_dir.chmod(0o755)

    assert stats.proc_errors >= 1
    assert any(isinstance(e, Fork) and e.child_pid == 300 for e in polls[1])


def test_auto_prefers_tracee_then_proc_then_replay(tmp_path: Path) -> None:
    from locard.sources import pick_source

    tracee_file = tmp_path / "tracee.ndjson"
    tracee_file.write_text("", encoding="utf-8")
    missing_tracee = tmp_path / "missing.ndjson"

    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _write_proc_entry(
        proc_root,
        100,
        ppid=1,
        starttime=1000,
        comm="bash",
        argv=["/bin/bash"],
        exe="/bin/bash",
    )
    # E114 (2): auto picks proc only when PID 1's comm matches proc_pid1_comm.
    _write_proc_entry(
        proc_root,
        1,
        ppid=0,
        starttime=1,
        comm="agent-sim",
        argv=["/bin/sh"],
        exe="/bin/sh",
    )
    missing_proc = tmp_path / "no_proc"

    replay_file = tmp_path / "sample.ndjson"
    replay_file.write_text("", encoding="utf-8")

    assert (
        pick_source(
            tracee_path=tracee_file,
            proc_root=proc_root,
            replay_paths=[replay_file],
        )
        == "tracee"
    )
    assert (
        pick_source(
            tracee_path=missing_tracee,
            proc_root=proc_root,
            replay_paths=[replay_file],
            proc_pid1_comm="agent-sim",
        )
        == "proc"
    )
    assert (
        pick_source(
            tracee_path=None,
            proc_root=proc_root,
            replay_paths=[replay_file],
            proc_pid1_comm="agent-sim",
        )
        == "proc"
    )
    assert (
        pick_source(
            tracee_path=missing_tracee,
            proc_root=missing_proc,
            replay_paths=[replay_file],
        )
        == "replay"
    )
    # E114 (2): an unset proc_pid1_comm never polls /proc, even when it is readable.
    assert (
        pick_source(
            tracee_path=missing_tracee,
            proc_root=proc_root,
            replay_paths=[replay_file],
        )
        == "replay"
    )


def test_seeded_ai_domain_enrolls_on_connect() -> None:
    tree = ProcessTree()
    rules = load_ai_signal_rules()
    netmap = NetMap(protect=rules.is_ai_domain)
    t0 = 1_000_000_000
    netmap.seed("api.openai.com", ["10.99.0.5"], t0, resolved_by_sensor=True)
    enroll = Enrollment(tree, netmap, rules)

    proc = ProcKey(200, 10)
    tree.apply(fork(t=t0 + 1, parent=(100, 1), child=proc))
    node = tree.apply(
        exec_(t=t0 + 2, proc=proc, path="/usr/bin/python3", argv=["python3", "sim.py"])
    )
    assert node is not None

    # 10 hours later (past normal DNS hold) and with no Dns event for `proc`.
    t_conn = t0 + 10 * 3600 * 1_000_000_000
    assert "api.openai.com" in netmap.names_for("10.99.0.5", t_conn, proc, port=443)
    sig = enroll.observe(connect(t=t_conn, proc=proc, addr="10.99.0.5", port=443), node)
    assert sig == Signal(kind="ai_domain", label="api.openai.com", key=proc, ts_ns=t_conn)
    assert enroll.root_of(proc) == proc


def test_inotify_canary_open_gives_canary_event(tmp_path: Path) -> None:
    from locard.procsource import InotifyCanaryWatch

    canary_file = tmp_path / "credentials.old"
    canary_file.write_text("AKIAFAKE000000000000\n", encoding="utf-8")

    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    src_cfg = Path(__file__).resolve().parents[1] / "config"
    for name in ("ai_signals.toml", "ai_domains.toml", "sensitive.toml", "fusion.toml", "identity.toml"):
        shutil.copy2(src_cfg / name, cfg_dir / name)
    (cfg_dir / "canaries.toml").write_text(
        f'canary_bits = 20.0\ndedupe_s = 60\n\n[[canary]]\nlabel = "aws-creds-canary"\npath = "{canary_file}"\n',
        encoding="utf-8",
    )

    pipeline = Pipeline(
        agent_id="00000000-0000-4000-8000-000000000000",
        policy_version=lambda: 1,
        config_dir=cfg_dir,
    )
    root = ProcKey(200, 10)
    pipeline.feed(fork(t=10, parent=(1, 1), child=root))
    pipeline.feed(
        exec_(t=11, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"])
    )

    watcher = InotifyCanaryWatch([canary_file])
    try:
        assert watcher.poll(0.0) == []
        _ = canary_file.read_text(encoding="utf-8")
        opened = watcher.poll(0.5)
    finally:
        close = getattr(watcher, "close", None)
        if callable(close):
            close()

    assert canary_file in opened
    payloads = pipeline.feed(open_(t=12, proc=root, path=str(opened[0])))
    assert len(payloads) == 1
    assert payloads[0]["event_type"] == "canary_touch"
    assert "aws-creds-canary" in payloads[0]["evidence"][0]["detail"]
    assert str(canary_file) not in json.dumps(payloads[0])


def test_env_key_name_enrolls(tmp_path: Path) -> None:
    from locard.events import EnvKey

    secret = "sk-secret-value-do-not-leak"
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _write_proc_entry(
        proc_root,
        100,
        ppid=1,
        starttime=1000,
        comm="bash",
        argv=["/bin/bash"],
        exe="/bin/bash",
    )

    def add_agent() -> None:
        pid_dir = _write_proc_entry(
            proc_root,
            200,
            ppid=100,
            starttime=2000,
            comm="python3",
            argv=["/usr/bin/python3", "sim.py"],
            exe="/usr/bin/python3",
        )
        (pid_dir / "environ").write_bytes(
            f"PATH=/usr/bin\x00OPENAI_API_KEY={secret}\x00HOME=/home/dev\x00".encode("utf-8")
        )

    polls, _ = _run_polls(proc_root, stop_after_sleeps=2, on_sleep={0: add_agent})
    env_events = [e for e in polls[1] if isinstance(e, EnvKey)]
    assert len(env_events) == 1
    env_ev = env_events[0]
    assert "OPENAI_API_KEY" in env_ev.names
    assert all(secret not in name and "=" not in name for name in env_ev.names)
    assert secret not in repr(env_ev)

    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    src_cfg = Path(__file__).resolve().parents[1] / "config"
    for name in ("ai_domains.toml", "canaries.toml", "sensitive.toml", "fusion.toml", "identity.toml"):
        shutil.copy2(src_cfg / name, cfg_dir / name)
    (cfg_dir / "ai_signals.toml").write_text(
        '[env_key.openai]\nnames = ["OPENAI_API_KEY"]\nsource = "OpenAI API docs"\n',
        encoding="utf-8",
    )

    rules = load_ai_signal_rules(
        path=cfg_dir / "ai_signals.toml",
        domains_path=cfg_dir / "ai_domains.toml",
    )
    tree = ProcessTree()
    netmap = NetMap(protect=rules.is_ai_domain)
    enroll = Enrollment(tree, netmap, rules)
    key_200 = ProcKey(env_ev.pid, env_ev.thread_start_ns)
    node = None
    for ev in polls[1]:
        applied = tree.apply(ev)
        if applied is not None and applied.key == key_200:
            node = applied
    assert node is not None
    sig = enroll.observe(env_ev, node)
    assert sig == Signal(kind="env_key", label="openai", key=key_200, ts_ns=env_ev.ts_ns)
    assert enroll.root_of(key_200) == key_200
    assert secret not in repr(sig)

    pipeline = Pipeline(
        agent_id="00000000-0000-4000-8000-000000000000",
        policy_version=lambda: 1,
        config_dir=cfg_dir,
    )
    emitted: list[dict[str, Any]] = []
    for ev in polls[1]:
        emitted.extend(pipeline.feed(ev))
    assert pipeline.stats.enrolled_roots == 1

    t = env_ev.ts_ns + 10
    emitted.extend(pipeline.feed(open_(t=t, proc=key_200, path="/work/customers.csv")))
    emitted.extend(
        pipeline.feed(
            dns_answer(t + 1, key_200, "daily-cloudcode-pa.googleapis.com", "10.0.0.9")
        )
    )
    taint_payloads = pipeline.feed(connect(t=t + 2, proc=key_200, addr="10.0.0.9", port=443))
    emitted.extend(taint_payloads)

    assert len(taint_payloads) == 1
    assert taint_payloads[0]["event_type"] == "taint_flow"
    assert secret not in json.dumps(emitted)


# ---------------------------------------------------------------------------
# T30 fix round (docs/TASKS.md "Fix round", E108, E111; bugs from docs/REVIEW-latest.md).
# ---------------------------------------------------------------------------

_NS = 1_000_000_000
_TCP_LISTEN = "0A"  # TCP_LISTEN = 10 in Linux include/net/tcp_states.h (as printed by net/tcp)
_O_WRONLY_LARGEFILE = 0o100001  # the card's fdinfo value: O_WRONLY (01) | O_LARGEFILE (0100000)


def _set_fd(pid_dir: Path, fd_num: int, target: str, flags: int = 0o100000) -> None:
    """Give a fake process one fd: the ``fd/<n>`` symlink and its ``fdinfo/<n>`` (octal flags)."""
    (pid_dir / "fd").mkdir(exist_ok=True)
    (pid_dir / "fdinfo").mkdir(exist_ok=True)
    _replace_symlink(pid_dir / "fd" / str(fd_num), target)
    (pid_dir / "fdinfo" / str(fd_num)).write_text(
        f"pos:\t0\nflags:\t0{flags:o}\nmnt_id:\t29\n", encoding="utf-8"
    )


def _set_tcp_table(proc_root: Path, pid_dir: Path, lines: tuple[str, ...]) -> None:
    text = _TCP_HEADER + "".join(lines)
    (pid_dir / "net" / "tcp").write_text(text, encoding="utf-8")
    (proc_root / "net" / "tcp").write_text(text, encoding="utf-8")


def _write_btime(proc_root: Path, btime_s: int) -> None:
    """Fake ``/proc/stat`` with the boot time line (seconds since 1970), as proc(5) prints it."""
    (proc_root / "stat").write_text(
        f"cpu  1 0 1 100 0 0 0 0 0 0\nbtime {btime_s}\nprocesses 100\n", encoding="utf-8"
    )


def _key(ev: AnyEvent) -> ProcKey:
    return ProcKey(ev.pid, ev.thread_start_ns)


def _about(ev: AnyEvent, pid: int) -> bool:
    """True when ``ev`` is an event of process ``pid`` or the Fork that creates it."""
    if isinstance(ev, Fork):
        return ev.child_pid == pid
    return ev.pid == pid


def _bash(proc_root: Path, pid: int = 100, *, ppid: int = 1, starttime: int = 1000) -> Path:
    return _write_proc_entry(
        proc_root, pid, ppid=ppid, starttime=starttime,
        comm="bash", argv=["/bin/bash"], exe="/bin/bash",
    )  # fmt: skip


def _python(
    proc_root: Path, pid: int = 200, *, ppid: int = 100, starttime: int = 2000, **kwargs: Any
) -> Path:
    return _write_proc_entry(
        proc_root, pid, ppid=ppid, starttime=starttime, comm="python3",
        argv=["/usr/bin/python3", "agent.py"], exe="/usr/bin/python3", **kwargs,
    )  # fmt: skip


def test_zombie_is_not_exec(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _bash(proc_root)
    pid_dir = _python(proc_root)

    def become_zombie() -> None:
        # What a zombie looks like (review of d204082): state Z, empty cmdline, exe gives ENOENT.
        _write_stat(pid_dir, 200, "python3", 100, 2000, state="Z")
        (pid_dir / "cmdline").write_bytes(b"")
        (pid_dir / "exe").unlink()
        (pid_dir / "cwd").unlink()
        shutil.rmtree(pid_dir / "fd")
        (pid_dir / "fd").mkdir()

    def reaped() -> None:
        shutil.rmtree(pid_dir)

    polls, _ = _run_polls(
        proc_root, stop_after_sleeps=3, on_sleep={0: become_zombie, 1: reaped}
    )

    assert [e for e in polls[1] if _about(e, 200)] == []  # zombie: no Exec, not yet an Exit
    gone = [e for e in polls[2] if _about(e, 200)]
    assert len(gone) == 1
    assert isinstance(gone[0], Exit)
    assert gone[0].process_exit is True


def test_unreadable_read_is_unchanged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _bash(proc_root)
    pid_dir = _python(proc_root)

    # A symlink can't be made unreadable with chmod, so EACCES comes from a patched os.readlink
    # (pathlib's Path.readlink calls it too), only for /proc/200/exe and only while `deny` is set.
    real_readlink = os.readlink
    deny = {"on": False}

    def fake_readlink(path: Any, *args: Any, **kwargs: Any) -> str:
        if deny["on"] and os.fspath(path) == str(pid_dir / "exe"):
            raise PermissionError(13, "Permission denied", os.fspath(path))
        return real_readlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "readlink", fake_readlink)

    stats = SourceStats()
    polls, _ = _run_polls(
        proc_root,
        stop_after_sleeps=3,
        on_sleep={0: lambda: deny.update(on=True), 1: lambda: deny.update(on=False)},
        stats=stats,
    )

    assert any(isinstance(e, Exec) and e.pid == 200 for e in polls[0])  # seen normally first
    assert [e for e in polls[1] + polls[2] if isinstance(e, Exec)] == []
    assert stats.proc_errors >= 1


def test_transient_stat_failure_is_not_exit(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _bash(proc_root)
    pid_dir = _python(proc_root)
    stat_file = pid_dir / "stat"

    try:
        polls, _ = _run_polls(
            proc_root,
            stop_after_sleeps=3,
            on_sleep={0: lambda: stat_file.chmod(0o000), 1: lambda: stat_file.chmod(0o644)},
        )
    finally:
        stat_file.chmod(0o644)

    assert any(isinstance(e, Exec) and e.pid == 200 for e in polls[0])
    later = [e for e in polls[1] + polls[2] if _about(e, 200)]
    assert [e for e in later if isinstance(e, (Exit, Fork, Exec))] == []


def test_file_open_flags_from_fdinfo(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _bash(proc_root)
    pid_dir = _python(proc_root)

    polls, _ = _run_polls(
        proc_root,
        stop_after_sleeps=2,
        on_sleep={0: lambda: _set_fd(pid_dir, 5, "/work/out.csv", _O_WRONLY_LARGEFILE)},
    )

    opens = [e for e in polls[1] if isinstance(e, FileOpen)]
    assert len(opens) == 1
    assert opens[0].pathname == "/work/out.csv"
    flags = opens[0].flags.split("|")  # same "A|B" form as Tracee's flags (events.py)
    assert "O_WRONLY" in flags
    assert "O_RDONLY" not in flags


def test_inherited_fds_not_reported_for_child(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    std = {0: "/dev/null", 1: "/dev/null", 2: "/dev/null"}
    _write_proc_entry(
        proc_root, 100, ppid=1, starttime=1000, comm="bash", argv=["/bin/bash"],
        exe="/bin/bash", fds={**std, 5: "/work/customers.csv"},
    )  # fmt: skip

    def spawn_child() -> None:
        # fd 5 is the parent's (same number, same path); fd 7 is the child's own open.
        _python(proc_root, fds={**std, 5: "/work/customers.csv", 7: "/work/notes.txt"})

    polls, _ = _run_polls(proc_root, stop_after_sleeps=2, on_sleep={0: spawn_child})

    assert any(isinstance(e, Fork) and e.child_pid == 200 for e in polls[1])
    child_opens = [e.pathname for e in polls[1] if isinstance(e, FileOpen) and e.pid == 200]
    assert child_opens == ["/work/notes.txt"]


def test_accepted_socket_is_not_connect(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _bash(proc_root)
    pid_dir = _python(proc_root)

    def serve_and_dial() -> None:
        _set_fd(pid_dir, 3, "socket:[500]")  # the listening socket
        _set_fd(pid_dir, 4, "socket:[501]")  # accept()ed from it: same local port 8080
        _set_fd(pid_dir, 6, "socket:[999]")  # an outgoing connect()
        _set_tcp_table(
            proc_root,
            pid_dir,
            (
                _tcp_line(0, "0.0.0.0", 8080, "0.0.0.0", 0, _TCP_LISTEN, inode=500),
                _tcp_line(1, "172.18.0.2", 8080, "172.18.0.9", 51000, "01", inode=501),
                _tcp_line(2, "172.18.0.2", 40000, "10.0.0.5", 443, "01", inode=999),
            ),
        )

    polls, _ = _run_polls(proc_root, stop_after_sleeps=2, on_sleep={0: serve_and_dial})

    connects = [(e.addr, e.port) for e in polls[1] if isinstance(e, Connect)]
    assert connects == [("10.0.0.5", 443)]  # the inbound 172.18.0.9:51000 is not a Connect


def test_child_fork_before_parent_exit(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _bash(proc_root, 50, ppid=1, starttime=500)
    _bash(proc_root, 100, ppid=50, starttime=1000)
    _write_proc_entry(
        proc_root, 200, ppid=50, starttime=2000, comm="sleep",
        argv=["/bin/sleep", "1"], exe="/bin/sleep",
    )  # fmt: skip

    def one_busy_gap() -> None:
        # Between two polls: 100 started 300 and exited; 200 exited and its PID was reused.
        shutil.rmtree(proc_root / "100")
        _python(proc_root, 300, ppid=100, starttime=3000)
        shutil.rmtree(proc_root / "200")
        _write_proc_entry(
            proc_root, 200, ppid=50, starttime=5000, comm="cat",
            argv=["/bin/cat", "a.txt"], exe="/bin/cat",
        )  # fmt: skip

    polls, _ = _run_polls(proc_root, stop_after_sleeps=2, on_sleep={0: one_busy_gap})
    poll = polls[1]

    def index_of(kind: type, pid: int) -> int:
        found = [i for i, e in enumerate(poll) if isinstance(e, kind) and _about(e, pid)]
        assert len(found) == 1, f"expected one {kind.__name__} about pid {pid}, got {len(found)}"
        return found[0]

    # The child's Fork names the vanished parent's real key and comes before that parent's Exit.
    fork_300 = poll[index_of(Fork, 300)]
    exit_100 = poll[index_of(Exit, 100)]
    assert isinstance(fork_300, Fork) and isinstance(exit_100, Exit)
    assert fork_300.parent_pid == 100
    assert _key(fork_300) == _key(exit_100)
    assert fork_300.parent_start_ns == exit_100.thread_start_ns
    assert index_of(Fork, 300) < index_of(Exit, 100)

    # PID reuse keeps the other order: the old process's Exit, then the new one's Fork.
    fork_200 = poll[index_of(Fork, 200)]
    exit_200 = poll[index_of(Exit, 200)]
    assert isinstance(fork_200, Fork)
    assert fork_200.child != _key(exit_200)
    assert index_of(Exit, 200) < index_of(Fork, 200)


def test_unknown_parent_follows_reader_convention(tmp_path: Path) -> None:
    # Convention looked up in reader.py / tree.py (E13, E14): the Tracee reader never invents a
    # parent. A process whose fork was not seen has NO Fork event; its first own event makes
    # ProcessTree._orphan create a node with parent=None and ppid_hint=<the event's ppid>.
    # So the /proc source must do the same: no Fork from a made-up key such as ProcKey(0, 0) or
    # ProcKey(<ppid>, 0); the Exec alone introduces the process, with the stat ppid in its header.
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _bash(proc_root)

    def spawn_orphans() -> None:
        _python(proc_root, 300, ppid=0, starttime=3000)  # parent outside the PID namespace
        _python(proc_root, 301, ppid=77, starttime=3100)  # parent 77 was never in /proc

    polls, _ = _run_polls(proc_root, stop_after_sleeps=2, on_sleep={0: spawn_orphans})

    tree = ProcessTree()
    for ev in polls[0] + polls[1]:
        tree.apply(ev)

    for pid, ppid in ((300, 0), (301, 77)):
        assert [e for e in polls[1] if isinstance(e, Fork) and e.child_pid == pid] == []
        execs = [e for e in polls[1] if isinstance(e, Exec) and e.pid == pid]
        assert len(execs) == 1
        node = tree.get(_key(execs[0]))
        assert node is not None
        assert node.parent is None
        assert node.ppid_hint == ppid
        assert node.identity == "python3:agent"  # E32a strips .py
    assert tree.get(ProcKey(0, 0)) is None
    assert tree.get(ProcKey(77, 0)) is None


def test_fork_exec_time_is_process_start(tmp_path: Path) -> None:
    # E111 (1): start time = btime (/proc/stat) + field 22 of /proc/<pid>/stat in clock ticks.
    clk_tck = os.sysconf("SC_CLK_TCK")  # the unit of field 22 (proc_pid_stat(5)); 100 here
    btime_s = int(_CLOCK_START) - 1000  # the fake host booted 1000 s before the first poll
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    old_dir = _bash(proc_root, starttime=500 * clk_tck)
    _write_btime(proc_root, btime_s)

    prev_poll_ns = int(_CLOCK_START) * _NS  # poll 1
    now_ns = prev_poll_ns + _NS  # poll 2, after one 1 s gap
    started_ticks = 1000 * clk_tck + (7 * clk_tck) // 10  # 300 ms before poll 2
    started_ns = btime_s * _NS + started_ticks * _NS // clk_tck

    def busy_gap() -> None:
        _python(proc_root, 200, ppid=100, starttime=started_ticks)
        # Started 5 s before poll 1 but first seen in poll 2: its time must be clamped.
        _python(proc_root, 201, ppid=100, starttime=995 * clk_tck)
        # An open by the OLD process: found at poll time, so it sorts after both starts.
        _set_fd(old_dir, 5, "/work/customers.csv")

    polls, _ = _run_polls(
        proc_root, min_gap_s=1.0, max_gap_s=1.0, stop_after_sleeps=2, on_sleep={0: busy_gap}
    )
    poll = polls[1]

    started = [e for e in poll if isinstance(e, (Fork, Exec)) and _about(e, 200)]
    assert [type(e) for e in started] == [Fork, Exec]
    for ev in started:
        assert abs(ev.ts_ns - started_ns) <= 1_000_000  # 1 ms slack for float arithmetic

    clamped = [e for e in poll if isinstance(e, (Fork, Exec)) and _about(e, 201)]
    assert [type(e) for e in clamped] == [Fork, Exec]
    for ev in clamped:
        assert prev_poll_ns <= ev.ts_ns <= now_ns

    assert any(isinstance(e, FileOpen) and e.pid == 100 for e in poll)
    times = [e.ts_ns for e in poll]
    assert times == sorted(times)
    assert all(prev_poll_ns <= t <= now_ns for t in times)


def test_read_uid_failure_is_unknown(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _bash(proc_root)
    status_file = proc_root / "200" / "status"

    def spawn_without_status() -> None:
        _python(proc_root)
        status_file.chmod(0o000)

    try:
        polls, _ = _run_polls(proc_root, stop_after_sleeps=2, on_sleep={0: spawn_without_status})
    finally:
        if status_file.exists():
            status_file.chmod(0o644)

    execs = [e for e in polls[1] if isinstance(e, Exec) and e.pid == 200]
    assert len(execs) == 1
    assert execs[0].uid is None  # unknown; 0 would claim the process runs as root


class _FakeCanaryWatch:
    """Stands in for InotifyCanaryWatch: reports ``paths`` as opened once, on the first poll."""

    def __init__(self, paths: list[Path]) -> None:
        self._pending = list(paths)

    def poll(self, timeout_s: float = 0.0) -> list[Path]:
        opened, self._pending = self._pending, []
        return opened

    def close(self) -> None:
        pass


def test_container_root_ignores_sensor_family(tmp_path: Path) -> None:
    # The shared PID namespace as `edr` sees it (compose `pid: "service:agent-sim"`): agent-sim's
    # tree under PID 1, and the sensor's own tree `sh -c` -> `uv run` -> python (the sensor)
    # -> a helper. Both top processes have ppid 0. The sensor's tree started FIRST here, which is
    # the case where d204082 picked `sh` as the container root.
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    canary = Path("/home/dev/.aws/credentials.old")
    _write_proc_entry(
        proc_root, 1, ppid=0, starttime=5000, comm="python3",
        argv=["/usr/bin/python3", "agent_sim.py"], exe="/usr/bin/python3",
    )  # fmt: skip
    _bash(proc_root, 20, ppid=1, starttime=5100)
    _write_proc_entry(
        proc_root, 40, ppid=0, starttime=1000, comm="sh",
        argv=["/bin/sh", "-c", "uv run python -m locard run"], exe="/bin/sh",
    )  # fmt: skip
    _write_proc_entry(
        proc_root, 41, ppid=40, starttime=1100, comm="uv",
        argv=["uv", "run", "python", "-m", "locard", "run"], exe="/usr/local/bin/uv",
    )  # fmt: skip
    _write_proc_entry(
        proc_root, 42, ppid=41, starttime=1200, comm="python",
        argv=["python", "-m", "locard", "run"], exe="/usr/bin/python3.11",
    )  # fmt: skip
    _write_proc_entry(
        proc_root, 43, ppid=42, starttime=1300, comm="getent",
        argv=["getent", "hosts", "mock-ai"], exe="/usr/bin/getent",
    )  # fmt: skip
    sensor_family = {40, 41, 42, 43}

    polls, _ = _run_polls(
        proc_root,
        stop_after_sleeps=2,
        canary_watch=_FakeCanaryWatch([canary]),
        own_pid=42,
    )
    events = polls[0] + polls[1]

    assert any(isinstance(e, Exec) and e.pid == 20 for e in events)  # agent-sim's tree is polled
    assert [e for e in events if any(_about(e, pid) for pid in sensor_family)] == []
    canary_opens = [e for e in events if isinstance(e, FileOpen) and e.pathname == str(canary)]
    assert [e.pid for e in canary_opens] == [1]


def test_env_names_filtered_to_rules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from locard.config import ENV_VAR as config_env_var
    from locard.events import EnvKey

    # The rules are the shipped config/ai_signals.toml, which lists OPENAI_API_KEY ([env_key.openai]).
    monkeypatch.delenv(config_env_var, raising=False)
    listed = {n for rule in load_ai_signal_rules().env_keys for n in rule.names}
    other_names = [f"APP_SETTING_{i:02d}" for i in range(29)]
    assert "OPENAI_API_KEY" in listed and not listed & set(other_names)

    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _bash(proc_root)

    def add_agent() -> None:
        pid_dir = _python(proc_root)
        entries = [f"{name}=value-{i}" for i, name in enumerate(other_names)]
        entries.insert(12, "OPENAI_API_KEY=sk-secret-value-do-not-leak")
        assert len(entries) == 30
        (pid_dir / "environ").write_bytes(("\x00".join(entries) + "\x00").encode("utf-8"))

    polls, _ = _run_polls(proc_root, stop_after_sleeps=2, on_sleep={0: add_agent})

    env_events = [e for e in polls[1] if isinstance(e, EnvKey)]
    assert len(env_events) == 1
    assert env_events[0].pid == 200
    assert tuple(env_events[0].names) == ("OPENAI_API_KEY",)


def _fake_getaddrinfo(table: dict[str, list[str]], slow: dict[str, threading.Event]) -> Any:
    """A ``socket.getaddrinfo`` that answers from ``table`` and never touches the network.

    A name in ``slow`` blocks until its event is set (the test sets it at the end), like a DNS
    server that doesn't answer; any other unknown name fails like NXDOMAIN.
    """

    def getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        name = host.decode() if isinstance(host, bytes) else str(host)
        if name in slow:
            slow[name].wait(10.0)
            raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")
        if name not in table:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        infos: list[tuple[Any, ...]] = []
        for addr in table[name]:
            if ":" in addr:
                infos.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (addr, 0, 0, 0)))
            else:
                infos.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, 0)))
        return infos

    return getaddrinfo


def _rules_with_domains(tmp_path: Path, file_name: str, domains: list[str]) -> Any:
    domains_file = tmp_path / file_name
    domains_file.write_text(
        "".join(
            f'[domains."{d}"]\nvendor = "Test"\nsource = "test fixture (T30 fix round)"\n\n'
            for d in domains
        ),
        encoding="utf-8",
    )
    return load_ai_signal_rules(domains_path=domains_file)


def test_seed_only_private_addresses(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from locard.procsource import seed_ai_domains

    # E108 (A): seed a name only when it resolves to a private or loopback address
    # (RFC 1918, 127/8, ::1, fc00::/7). The resolver seam is socket.getaddrinfo, as in d204082.
    addr_of = {
        "mock-ai.test": "10.0.0.5",
        "loopback-ai.test": "127.0.0.2",
        "ula-ai.test": "fd00::1",
        "public-ai.test": "142.250.1.1",
    }
    slow: dict[str, threading.Event] = {}
    monkeypatch.setattr(
        socket, "getaddrinfo", _fake_getaddrinfo({n: [a] for n, a in addr_of.items()}, slow)
    )
    asker = ProcKey(200, 10)
    now_ns = 1_000_000_000

    rules = _rules_with_domains(tmp_path, "ai_domains.toml", list(addr_of))
    netmap = NetMap(protect=rules.is_ai_domain)
    seed_ai_domains(netmap, rules, now_ns)

    for name in ("mock-ai.test", "loopback-ai.test", "ula-ai.test"):
        assert netmap.names_for(addr_of[name], now_ns + 1, asker, port=443) == frozenset({name})
    assert netmap.names_for(addr_of["public-ai.test"], now_ns + 1, asker, port=443) == frozenset()

    # Resolution timeout: 2 s per name (E108). One name never answers; the sensor gives up on it
    # after about 2 s of real time and still seeds the other one.
    slow["silent-ai.test"] = threading.Event()
    rules = _rules_with_domains(tmp_path, "slow_domains.toml", ["silent-ai.test", "mock-ai.test"])
    netmap = NetMap(protect=rules.is_ai_domain)
    began = time.monotonic()
    try:
        seed_ai_domains(netmap, rules, now_ns)
        elapsed = time.monotonic() - began
    finally:
        slow["silent-ai.test"].set()  # let a resolver thread, if any, finish

    assert 1.5 <= elapsed <= 4.0, f"gave up after {elapsed:.2f} s, expected about 2 s"
    assert netmap.names_for("10.0.0.5", now_ns + 1, asker, port=443) == frozenset({"mock-ai.test"})


def test_seed_ai_domains_seeds_port_443_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """P14 item 7: seed_ai_domains seeds port 443 and nothing else (A4-1, D3)."""
    from locard.procsource import seed_ai_domains

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo({"mock-ai.test": ["10.0.0.5"]}, {}))
    rules = _rules_with_domains(tmp_path, "ai_domains.toml", ["mock-ai.test"])
    netmap = NetMap(protect=rules.is_ai_domain)
    seed_ai_domains(netmap, rules, 1_000_000_000)

    asker = ProcKey(200, 10)
    assert netmap.names_for("10.0.0.5", 1_000_000_001, asker, port=443) == frozenset({"mock-ai.test"})
    assert netmap.names_for("10.0.0.5", 1_000_000_001, asker, port=5173) == frozenset()
    assert netmap.names_for("10.0.0.5", 1_000_000_001, asker) == frozenset()


def _fake_proc_with_pid1(tmp_path: Path, dir_name: str, pid1_comm: str) -> Path:
    # ``dir_name`` is neutral on purpose: a logged path must not contain the comm by accident.
    proc_root = tmp_path / dir_name
    proc_root.mkdir()
    _write_proc_entry(
        proc_root, 1, ppid=0, starttime=100, comm=pid1_comm,
        argv=[f"/usr/bin/{pid1_comm}"], exe=f"/usr/bin/{pid1_comm}",
    )  # fmt: skip
    assert (proc_root / "1" / "comm").read_text(encoding="utf-8") == f"{pid1_comm}\n"
    return proc_root


def test_auto_picks_proc_only_in_shared_namespace(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from locard.sources import pick_source

    # E111 (2). `proc_pid1_comm` is the settings name in E111; pick_source takes it under the
    # same name (the test writer's reading: E102's signature has no parameter for it yet).
    tracee_file = tmp_path / "tracee.ndjson"
    tracee_file.write_text("", encoding="utf-8")
    missing_tracee = tmp_path / "missing.ndjson"
    replay_file = tmp_path / "sample.ndjson"  # no "proc", "systemd" or "agent-sim" in its path
    replay_file.write_text("", encoding="utf-8")
    host_proc = _fake_proc_with_pid1(tmp_path, "root-a", "systemd")  # a whole host: PID 1 is not agent-sim
    shared_proc = _fake_proc_with_pid1(tmp_path, "root-b", "agent-sim")

    assert (
        pick_source(
            tracee_path=missing_tracee,
            proc_root=shared_proc,
            replay_paths=[],
            proc_pid1_comm="agent-sim",
        )
        == "proc"
    )

    # Tracee still comes first when its file is there.
    assert (
        pick_source(
            tracee_path=tracee_file,
            proc_root=host_proc,
            replay_paths=[],
            proc_pid1_comm="agent-sim",
        )
        == "tracee"
    )

    caplog.clear()
    with caplog.at_level(logging.INFO):
        chosen = pick_source(
            tracee_path=missing_tracee,
            proc_root=host_proc,
            replay_paths=[replay_file],
            proc_pid1_comm="agent-sim",
        )
    assert chosen != "proc"

    # One log line says which source was picked and why /proc was not: it names the source and
    # the PID 1 it found ("systemd") or the one it wanted ("agent-sim").
    messages = [r.getMessage() for r in caplog.records]
    assert any(
        chosen in m and ("systemd" in m or "agent-sim" in m) for m in messages
    ), messages


def test_auto_can_pick_replay(tmp_path: Path) -> None:
    from locard.sources import pick_source

    replay_file = tmp_path / "sample.ndjson"
    replay_file.write_text("", encoding="utf-8")
    host_proc = _fake_proc_with_pid1(tmp_path, "root-a", "systemd")  # readable, but not the shared namespace

    assert (
        pick_source(
            tracee_path=None,
            proc_root=host_proc,
            replay_paths=[replay_file],
            proc_pid1_comm="agent-sim",
        )
        == "replay"
    )
    assert (
        pick_source(
            tracee_path=tmp_path / "missing.ndjson",
            proc_root=host_proc,
            replay_paths=[replay_file],
            proc_pid1_comm="agent-sim",
        )
        == "replay"
    )


def test_min_gap_from_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import locard.__main__ as main_mod

    # E85: every setting is also LOCARD_<FIELD>; the field is `proc_min_gap_s` (card).
    monkeypatch.setenv("LOCARD_PROC_MIN_GAP_S", "0.25")
    calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def spy_proc_source(*args: Any, **kwargs: Any) -> Iterator[AnyEvent | None]:
        calls.append((args, kwargs))
        return iter([])  # never polls the real /proc of the machine running the tests

    monkeypatch.setattr(main_mod, "proc_source", spy_proc_source)
    monkeypatch.setattr(main_mod, "build_canary_watch", lambda *a, **k: None, raising=False)
    monkeypatch.setattr(main_mod.runner, "run", lambda *a, **k: 0)  # no loop, no server

    rc = main_mod.main(
        ["run", "--source", "proc", "--dry-run", "--state-dir", str(tmp_path / "state")]
    )

    assert rc == 0
    assert len(calls) == 1
    assert calls[0][1].get("min_gap_s") == 0.25


def test_resolve_canary_paths_skips_unreadable(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("running as root ignores chmod 000")

    from locard.canary import CanaryRules
    from locard.procsource import resolve_canary_paths

    locked_dir = tmp_path / "locked"
    locked_dir.mkdir()
    unreadable = locked_dir / "credentials.old"
    unreadable.write_text("secret", encoding="utf-8")
    readable = tmp_path / "readable.txt"
    readable.write_text("ok", encoding="utf-8")

    rules = CanaryRules(
        bits=1.0,
        dedupe_s=60,
        by_path={str(unreadable): "unreadable", str(readable): "readable"},
        allow=frozenset(),
    )

    locked_dir.chmod(0o000)
    try:
        assert resolve_canary_paths(rules) == [readable]
    finally:
        locked_dir.chmod(0o700)


def test_proc_canary_watch_uses_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from locard.canary import kernel_dev
    from locard.procsource import build_canary_watch

    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    (cfg_dir / "canaries.toml").write_text(
        "\n".join(
            [
                "canary_bits = 20",
                "dedupe_s = 600",
                "",
                "[[canary]]",
                'label = "aws_credentials_backup"',
                'path = "~/.aws/credentials.old"',
                'source = "test decoy 1"',
                "",
                "[[canary]]",
                'label = "ssh_key_backup"',
                'path = "~/.ssh/id_ed25519_backup"',
                'source = "test decoy 2"',
                "",
                "[[canary]]",
                'label = "vpn_passwords"',
                'path = "~/Documents/vpn-passwords.txt"',
                'source = "test decoy 3"',
                "",
            ]
        ),
        encoding="utf-8",
    )

    home = tmp_path / "home" / "dev"
    monkeypatch.setenv("HOME", str(home))
    intact = home / ".aws" / "credentials.old"
    replaced = home / ".ssh" / "id_ed25519_backup"
    unlisted = home / "Documents" / "vpn-passwords.txt"
    for p in (intact, replaced, unlisted):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("content\n", encoding="utf-8")

    st_intact = intact.stat()
    st_replaced = replaced.stat()
    manifest_path = tmp_path / "canaries.json"
    manifest_path.write_text(
        json.dumps(
            {
                "canaries": [
                    {
                        "label": "aws_credentials_backup",
                        "path": str(intact),
                        "user": "dev",
                        "dev": kernel_dev(st_intact.st_dev),
                        "inode": st_intact.st_ino,
                        "sha256": "a" * 64,
                        "planted_at": "2026-11-16T00:00:00Z",
                    },
                    {
                        "label": "ssh_key_backup",
                        "path": str(replaced),
                        "user": "dev",
                        "dev": kernel_dev(st_replaced.st_dev),
                        "inode": st_replaced.st_ino + 99999,
                        "sha256": "b" * 64,
                        "planted_at": "2026-11-16T00:00:00Z",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    watch = build_canary_watch(cfg_dir, manifest_path=manifest_path)
    assert watch is not None
    try:
        unlisted.read_bytes()
        replaced.read_bytes()
        intact.read_bytes()
        opened = watch.poll(timeout_s=0.05)
        assert opened == [intact]
    finally:
        watch.close()


def test_run_live_reads_state_dir_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import locard.__main__ as main_mod

    state_dir = tmp_path / "state"
    state_dir.mkdir()
    monkeypatch.setenv("LOCARD_STATE_DIR", str(state_dir))

    pipeline_kwargs: list[dict[str, Any]] = []
    watch_kwargs: list[dict[str, Any]] = []

    def spy_pipeline(*args: Any, **kwargs: Any) -> Any:
        pipeline_kwargs.append(kwargs)
        return Pipeline(*args, **kwargs)

    def spy_build_watch(*args: Any, **kwargs: Any) -> None:
        watch_kwargs.append(kwargs)
        return None

    def fake_run(
        settings: Any,
        source: Any,
        build_pipeline: Callable[[str], Any],
        *args: Any,
        **kwargs: Any,
    ) -> int:
        build_pipeline("agent-test")
        return 0

    monkeypatch.setattr(main_mod, "Pipeline", spy_pipeline)
    monkeypatch.setattr(main_mod, "build_canary_watch", spy_build_watch, raising=False)
    monkeypatch.setattr(main_mod, "proc_source", lambda *a, **k: iter([]))
    monkeypatch.setattr(main_mod, "seed_ai_domains", lambda *a, **k: 0)
    monkeypatch.setattr(main_mod.runner, "run", fake_run)

    rc = main_mod.main(["run", "--source", "proc", "--dry-run"])
    assert rc == 0
    expected_manifest = state_dir / "canaries.json"
    assert len(pipeline_kwargs) == 1
    assert pipeline_kwargs[0].get("manifest_path") == expected_manifest
    assert len(watch_kwargs) == 1
    assert watch_kwargs[0].get("manifest_path") == expected_manifest

    pipeline_kwargs.clear()
    replay_file = tmp_path / "empty.ndjson"
    replay_file.write_text("", encoding="utf-8")
    rc_replay = main_mod.main(
        ["run", "--source", "replay", "--replay", str(replay_file), "--dry-run"]
    )
    assert rc_replay == 0
    assert len(pipeline_kwargs) == 1
    assert pipeline_kwargs[0].get("manifest_path") is None


def test_canary_manifest_env_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """T44 / E125: LOCARD_CANARY_MANIFEST reaches the pipeline and canary watch in live mode."""
    import locard.__main__ as main_mod

    state_dir = tmp_path / "state"
    state_dir.mkdir()
    override = tmp_path / "elsewhere" / "c.json"
    monkeypatch.setenv("LOCARD_STATE_DIR", str(state_dir))
    monkeypatch.setenv("LOCARD_CANARY_MANIFEST", str(override))

    pipeline_kwargs: list[dict[str, Any]] = []
    watch_kwargs: list[dict[str, Any]] = []

    def spy_pipeline(*args: Any, **kwargs: Any) -> Any:
        pipeline_kwargs.append(kwargs)
        return Pipeline(*args, **kwargs)

    def spy_build_watch(*args: Any, **kwargs: Any) -> None:
        watch_kwargs.append(kwargs)
        return None

    def fake_run(
        settings: Any,
        source: Any,
        build_pipeline: Callable[[str], Any],
        *args: Any,
        **kwargs: Any,
    ) -> int:
        build_pipeline("agent-test")
        return 0

    monkeypatch.setattr(main_mod, "Pipeline", spy_pipeline)
    monkeypatch.setattr(main_mod, "build_canary_watch", spy_build_watch, raising=False)
    monkeypatch.setattr(main_mod, "proc_source", lambda *a, **k: iter([]))
    monkeypatch.setattr(main_mod, "seed_ai_domains", lambda *a, **k: 0)
    monkeypatch.setattr(main_mod.runner, "run", fake_run)

    assert main_mod.main(["run", "--source", "proc", "--dry-run"]) == 0
    assert len(pipeline_kwargs) == 1
    assert pipeline_kwargs[0].get("manifest_path") == override
    assert len(watch_kwargs) == 1
    assert watch_kwargs[0].get("manifest_path") == override

    pipeline_kwargs.clear()
    replay_file = tmp_path / "empty.ndjson"
    replay_file.write_text("", encoding="utf-8")
    assert (
        main_mod.main(["run", "--source", "replay", "--replay", str(replay_file), "--dry-run"]) == 0
    )
    assert len(pipeline_kwargs) == 1
    assert pipeline_kwargs[0].get("manifest_path") is None


# --- T47b: inotify hits go to the agent tree (E137) -------------------------------------------


def _agent_tree_proc(tmp_path: Path) -> Path:
    """Fake `/proc` as `edr` sees the compose stack: PID 1 `bash` (the loop), child `python3`."""
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _bash(proc_root, 1, ppid=0, starttime=1000)
    _python(proc_root, 200, ppid=1, starttime=2000)
    return proc_root


def _learn_keys(proc_root: Path) -> tuple[ProcKey, ProcKey]:
    """Keys of PID 1 and the python child, read off a first run without any inotify watch."""
    polls, _ = _run_polls(proc_root, stop_after_sleeps=1)
    execs = {e.pid: _key(e) for e in polls[0] if isinstance(e, Exec)}
    return execs[1], execs[200]


def _canary_opens(polls: list[list[AnyEvent]], canary: Path) -> list[FileOpen]:
    return [
        e for poll in polls for e in poll if isinstance(e, FileOpen) and e.pathname == str(canary)
    ]


def test_hit_attributed_to_single_agent_root(tmp_path: Path) -> None:
    proc_root = _agent_tree_proc(tmp_path)
    pid1_key, agent_key = _learn_keys(proc_root)
    canary = Path("/home/agent/.aws/credentials.old")

    polls, _ = _run_polls(
        proc_root,
        stop_after_sleeps=2,
        canary_watch=_FakeCanaryWatch([canary]),
        attribute_to=lambda: agent_key,
    )

    assert [_key(e) for e in _canary_opens(polls, canary)] == [agent_key]
    assert agent_key != pid1_key


def test_hit_falls_back_to_pid1_without_agent(tmp_path: Path) -> None:
    proc_root = _agent_tree_proc(tmp_path)
    pid1_key, _agent_key = _learn_keys(proc_root)
    canary = Path("/home/agent/.aws/credentials.old")

    polls, _ = _run_polls(
        proc_root,
        stop_after_sleeps=2,
        canary_watch=_FakeCanaryWatch([canary]),
        attribute_to=lambda: None,
    )

    assert [_key(e) for e in _canary_opens(polls, canary)] == [pid1_key]


def test_hit_falls_back_when_agent_gone(tmp_path: Path) -> None:
    proc_root = _agent_tree_proc(tmp_path)
    pid1_key, _agent_key = _learn_keys(proc_root)
    canary = Path("/home/agent/.aws/credentials.old")
    gone = ProcKey(999, 12345)  # a key that is not in the current scan

    polls, _ = _run_polls(
        proc_root,
        stop_after_sleeps=2,
        canary_watch=_FakeCanaryWatch([canary]),
        attribute_to=lambda: gone,
    )

    assert [_key(e) for e in _canary_opens(polls, canary)] == [pid1_key]


# The walk starts at the homes `resolve_canary_paths` uses (/root, /home/*, $HOME). The card gives no
# way to inject the homes, so these two rows set $HOME and look only at what is under `tmp_path`.
# Open question in the report: a `homes` parameter would make them hermetic.


def _sensitive_rules() -> Any:
    from locard.detectors.taint import load_sensitive_rules

    return load_sensitive_rules()


def test_sensitive_paths_from_globs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from locard.procsource import resolve_sensitive_paths

    home = tmp_path / "home"
    wanted = home / "work" / "sample" / "customers.csv"
    wanted.parent.mkdir(parents=True)
    wanted.write_text("id,name\n1,x\n", encoding="utf-8")
    hidden = home / "work" / "sample" / ".git" / "x" / "customers.csv"
    hidden.parent.mkdir(parents=True)
    hidden.write_text("id,name\n", encoding="utf-8")
    (home / "notes.txt").write_text("hello\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))

    found = resolve_sensitive_paths(_sensitive_rules())

    assert [p for p in found if tmp_path in p.parents] == [wanted]


def test_sensitive_walk_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from locard import procsource

    monkeypatch.setattr(procsource, "MAX_WALK_ENTRIES", 30)
    home = tmp_path / "home"
    home.mkdir()
    early = home / "customers.csv"
    early.write_text("id\n", encoding="utf-8")
    big = home / "zz_big"
    big.mkdir()
    for i in range(200):
        (big / f"f{i}.txt").write_text("x", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))

    with caplog.at_level(logging.WARNING, logger="locard.procsource"):
        found = procsource.resolve_sensitive_paths(_sensitive_rules())

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert early in found  # what it found before the limit is still returned


def test_literal_home_sensitive_patterns_resolved(tmp_path: Path) -> None:
    # E140 (3): literal "~/..." patterns are resolved directly, like canaries, so hidden
    # folders (.ssh, .aws) that the walk skips are still watched.
    from locard.procsource import resolve_sensitive_paths

    home = tmp_path / "home"
    key = home / ".ssh" / "id_ed25519"
    creds = home / ".aws" / "credentials"
    for f in (key, creds):
        f.parent.mkdir(parents=True)
        f.write_text("secret\n", encoding="utf-8")

    found = resolve_sensitive_paths(_sensitive_rules(), homes=[home])

    assert key in found
    assert creds in found


def test_sensitive_walk_warns_once_per_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # E140 (2): load a fresh copy of the module so its "already warned" state starts clean
    # whatever ran before; the copy's logger carries the copy's name, so capture the root.
    import importlib.util
    import sys

    from locard import procsource as original

    spec = importlib.util.spec_from_file_location("procsource_fresh_copy", original.__file__)
    assert spec is not None and spec.loader is not None
    fresh = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, fresh)  # dataclasses look the module up here
    spec.loader.exec_module(fresh)
    monkeypatch.setattr(fresh, "MAX_WALK_ENTRIES", 30)
    home = tmp_path / "home"
    home.mkdir()
    big = home / "big"
    big.mkdir()
    for i in range(200):
        (big / f"f{i}.txt").write_text("x", encoding="utf-8")
    rules = _sensitive_rules()

    with caplog.at_level(logging.WARNING):
        fresh.resolve_sensitive_paths(rules, homes=[home])
        fresh.resolve_sensitive_paths(rules, homes=[home])

    walk_warnings = [
        r for r in caplog.records if r.levelno == logging.WARNING and "walk stopped" in r.getMessage()
    ]
    assert len(walk_warnings) == 1


def test_watch_adds_file_created_later(tmp_path: Path) -> None:
    from locard.procsource import RESOLVE_EVERY_S, InotifyCanaryWatch

    export = tmp_path / "customers.csv"
    clock = _FakeClock()

    def resolve() -> list[Path]:
        return [export] if export.exists() else []

    watch = InotifyCanaryWatch([], resolve=resolve, clock=clock)
    try:
        assert watch.poll(0.0) == []
        export.write_text("id,name\n1,x\n", encoding="utf-8")  # appears after the sensor started
        clock.advance(RESOLVE_EVERY_S)
        watch.poll(0.0)  # re-resolves here and adds the new path
        _ = export.read_text(encoding="utf-8")
        opened = watch.poll(0.5)
    finally:
        watch.close()

    assert opened == [export]


# --- T47b fix round: same-poll attribution (Gemini review t47b-rev edge case 1) ----------------


class _LatchedWatch:
    """Stands in for InotifyCanaryWatch: reports ``paths`` once, on the first poll after release()."""

    def __init__(self, paths: list[Path]) -> None:
        self._pending = list(paths)
        self._released = False

    def release(self) -> None:
        self._released = True

    def poll(self, timeout_s: float = 0.0) -> list[Path]:
        if not self._released:
            return []
        opened, self._pending = self._pending, []
        return opened

    def close(self) -> None:
        pass


def test_same_poll_enroll_then_hit_attributes_to_agent(tmp_path: Path) -> None:
    # One poll sees the agent's Exec, its AI connect and the inotify hit on customers.csv. The
    # hit must be blamed on the agent that this same poll enrolls, not on PID 1 (`bash`).
    export = Path("/work/customers.csv")
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    _bash(proc_root, 1, ppid=0, starttime=1000)
    pipeline = Pipeline(agent_id="00000000-0000-4000-8000-000000000000", policy_version=lambda: 1)
    for ip in ("10.99.0.5", "10.99.0.6"):
        pipeline.netmap.seed("api.openai.com", [ip], int(_CLOCK_START * _NS), resolved_by_sensor=True)
    watch = _LatchedWatch([export])
    agent_dir: list[Path] = []

    def agent_starts_and_connects() -> None:
        pid_dir = _python(proc_root, 200, ppid=1, starttime=2000)
        _set_fd(pid_dir, 5, "socket:[700]")
        _set_tcp_table(
            proc_root, pid_dir,
            (_tcp_line(0, "172.18.0.2", 40000, "10.99.0.5", 443, "01", inode=700),),
        )  # fmt: skip
        agent_dir.append(pid_dir)
        watch.release()  # the hit arrives in this same poll

    def agent_connects_again() -> None:
        _set_fd(agent_dir[0], 6, "socket:[701]")
        _set_tcp_table(
            proc_root, agent_dir[0],
            (
                _tcp_line(0, "172.18.0.2", 40000, "10.99.0.5", 443, "01", inode=700),
                _tcp_line(1, "172.18.0.2", 40001, "10.99.0.6", 443, "01", inode=701),
            ),
        )  # fmt: skip

    clock = _FakeClock()
    callbacks = {0: agent_starts_and_connects, 1: agent_connects_again}
    sleeps: list[float] = []

    class _Done(Exception):
        pass

    def fake_sleep(dt: float) -> None:
        idx = len(sleeps)
        sleeps.append(dt)
        clock.advance(dt)
        if idx in callbacks:
            callbacks[idx]()
        if len(sleeps) >= 3:
            raise _Done

    source = _proc_source(
        proc_root, min_gap_s=0.1, max_gap_s=0.8, clock=clock, sleep=fake_sleep,
        canary_watch=watch, attribute_to=pipeline.live_agent_root,
    )  # fmt: skip
    opens: list[FileOpen] = []
    payloads: list[dict[str, Any]] = []
    agent_key: ProcKey | None = None
    pid1_key: ProcKey | None = None
    try:
        for ev in source:
            if ev is None:
                continue
            if isinstance(ev, Exec) and ev.pid == 1:
                pid1_key = _key(ev)
            if isinstance(ev, Exec) and ev.pid == 200:
                agent_key = _key(ev)
            if isinstance(ev, FileOpen) and ev.pathname == str(export):
                opens.append(ev)
            payloads.extend(pipeline.feed(ev))
    except _Done:
        pass

    assert agent_key is not None and pid1_key is not None
    assert [_key(e) for e in opens] == [agent_key]  # not PID 1
    assert pipeline.live_agent_root() == agent_key
    assert [p["event_type"] for p in payloads if p["event_type"] == "taint_flow"] == ["taint_flow"]


# --- T74 (Astra #6, option A): sensitive files raise a hit on read, canaries on any open -------
# Assumed interface: InotifyCanaryWatch(canary_paths, *, sensitive_paths=[...]) -- a separate
# keyword for sensitive paths (IN_ACCESS); the positional list stays canaries (IN_OPEN).


def test_sensitive_write_only_open_gives_no_hit(tmp_path: Path) -> None:
    from locard.procsource import InotifyCanaryWatch

    target = tmp_path / "customers.csv"
    target.write_text("id,name\n", encoding="utf-8")
    watch = InotifyCanaryWatch([], sensitive_paths=[target])
    try:
        assert watch.poll(0.0) == []
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("id,name\n1,x\n")
        assert watch.poll(0.3) == []
    finally:
        watch.close()


def test_sensitive_read_gives_hit(tmp_path: Path) -> None:
    from locard.procsource import InotifyCanaryWatch

    target = tmp_path / "customers.csv"
    target.write_text("id,name\n1,x\n", encoding="utf-8")
    watch = InotifyCanaryWatch([], sensitive_paths=[target])
    try:
        assert watch.poll(0.0) == []
        with open(target, encoding="utf-8") as fh:
            fh.read()
        assert watch.poll(0.5) == [target]
    finally:
        watch.close()


def test_canary_open_without_read_still_hits(tmp_path: Path) -> None:
    """Regression guard: any open of a canary counts, even without a read (E-canary rule)."""
    from locard.procsource import InotifyCanaryWatch

    canary = tmp_path / "credentials.old"
    canary.write_text("AKIAFAKE000000000000\n", encoding="utf-8")
    watch = InotifyCanaryWatch([canary])
    try:
        assert watch.poll(0.0) == []
        with open(canary, encoding="utf-8"):
            pass
        assert watch.poll(0.5) == [canary]
    finally:
        watch.close()
