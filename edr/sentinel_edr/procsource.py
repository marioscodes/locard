"""Degraded-mode /proc polling and inotify file watcher (T30, T47b, E79, E88, E100-E103, E108, E111, E137).

What:
- ``proc_source`` polls a ``/proc`` tree (real or fake in tests) on an exponential backoff
  schedule and emits ``events.py`` objects (``Fork``, ``Exec``, ``Exit``, ``FileOpen``,
  ``Connect``, ``EnvKey``) by diffing consecutive process snapshots.
- ``InotifyCanaryWatch`` uses Linux ``inotify`` via stdlib ``ctypes`` to detect ``IN_OPEN``
  on planted canaries and ``IN_ACCESS`` on files matching ``sensitive.toml`` without extra privileges
  (E101, E102, E137, E168). ``resolve_sensitive_paths`` finds those files with a bounded walk of the
  homes, and the watch re-resolves every ``RESOLVE_EVERY_S`` so files created later are added.
- ``seed_ai_domains`` resolves listed AI domains with a 2 s timeout and seeds private/loopback
  addresses into ``NetMap`` (E108); ``resolve_canary_paths`` and ``build_canary_watch`` wire
  E101 startup helpers for ``__main__``.

Why it is built this way:
- **Zero privileges (E88).** In the default Docker Compose stack, ``edr`` shares
  ``agent-sim``'s PID namespace (``pid: "service:agent-sim"``) with the same UID (S1 A) and
  no ``cap_add``. No eBPF, no ``SYS_PTRACE``.
- **Values never leave ``environ`` (E103, E111).** Reading ``/proc/<pid>/environ`` slices only
  the variable name before ``=``, keeps only names listed in ``ai_signals.toml``, and emits
  ``EnvKey(names=...)``, which has no value field.
- **No fabricated DNS events (E102, E108).** ``/proc`` cannot see DNS packets; startup seeds
  private/loopback AI endpoints (e.g. ``mock-ai``) via ``NetMap.seed()`` and ``Connect``
  comes from outgoing socket inodes in ``net/tcp{,6}``.
- **Known blind spots (T30 card).** Processes, file opens, and connects shorter than the poll
  gap (50 ms–1 s) are missed; model weights mmapped and closed are missed; UDP/QUIC traffic is
  missed; ``environ`` reflects exec-time environment only (not later ``setenv`` or config
  files); ``setproctitle`` rewrites of ``cmdline`` trigger a synthetic ``Exec``; parent of a
  process whose parent never appeared in ``/proc`` is unknown.
- **Who an inotify hit is blamed on (E101, E137).** inotify reports an open or access without
  identifying the process, and short-lived processes like ``cat``/``head`` can exit before the
  next scan. The rule: when **exactly one** enrolled agent tree is live (``attribute_to``, which
  ``__main__`` wires to ``Pipeline.live_agent_root``), the hit goes to that agent's root;
  with zero or several, to the container's root process as before. Why exactly one: with one
  agent in the container it is the only candidate that can send data to an AI (measured in
  T47-C: taint 6/6, 0 false flows on the ``coding`` plan); with two we would be guessing, so we
  fall back and taint stays silent. Before this, PID 1 (``bash:loop``) was blamed, which read
  nothing and is never in the agent's tree, so taint could not fire and the freeze had no
  target. **Honest limit:** this is container-level attribution: we know the agent tree, not
  the reading process, and another process in the container that opens the file while one
  agent is live is blamed on that agent. The pipeline's evidence text says "container-level".
"""

from __future__ import annotations

import ctypes
import ctypes.util
import ipaddress
import logging
import os
import posixpath
import select
import socket
import struct
import threading
import time
from collections.abc import Callable, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path

from sentinel_edr.canary import CanaryRules, load_canary_rules
from sentinel_edr.detectors.taint import SensitiveRules, load_sensitive_rules
from sentinel_edr.enroll import AiSignalRules, load_ai_signal_rules
from sentinel_edr.events import (
    AnyEvent,
    Connect,
    EnvKey,
    Exec,
    Exit,
    FileOpen,
    Fork,
    ProcKey,
)
from sentinel_edr.netmap import NetMap
from sentinel_edr.sources import NS_PER_S, Source, SourceStats

log = logging.getLogger(__name__)

# T30 / E79: polling gap bounds. Both are unverified judgement calls balancing short-lived
# process/fd capture against idle CPU overhead.
DEFAULT_MIN_GAP_S = 0.05
DEFAULT_MAX_GAP_S = 1.0  # matches settings.DEFAULT_TICK_S so runner ticks/heartbeats stay timely

# E108: per-domain DNS resolution timeout at startup (2 s) so unreachable names do not stall.
DEFAULT_DNS_TIMEOUT_S = 2.0

# Linux /proc/<pid>/stat clock ticks per second (POSIX sysconf SC_CLK_TCK; 100 Hz fallback is
# standard x86_64/arm64 Linux USER_HZ; unverified on our kernels per E111 (1)).
try:
    _CLK_TCK = os.sysconf("SC_CLK_TCK")
except (AttributeError, ValueError, OSError):
    _CLK_TCK = 100
_NS_PER_TICK = NS_PER_S // _CLK_TCK

# Field offsets in /proc/<pid>/stat after the closing ')' of `(comm)` (0-indexed):
# field 3 is state (index 0), field 4 is ppid (index 1), field 22 is starttime (index 19).
# Source: Linux proc_pid_stat(5) man page (unverified across kernels outside Ubuntu 24.04).
_STAT_AFTER_COMM_MIN_FIELDS = 20
_STAT_STATE_IDX = 0
_STAT_PPID_IDX = 1
_STAT_STARTTIME_IDX = 19

# Linux TASK_COMM_LEN is 16 bytes including NUL -> at most 15 chars (events.py).
_COMM_MAX_CHARS = 15

# TCP states from Linux include/net/tcp_states.h (unverified outside Linux procfs):
# 01 = TCP_ESTABLISHED, 02 = TCP_SYN_SENT, 0A = TCP_LISTEN.
_TCP_ACTIVE_STATES = frozenset({"01", "02"})
_TCP_LISTEN_STATE = "0A"

# Private and loopback IP ranges allowed for NetMap.seed (E108: RFC 1918, 127/8, ::1, fc00::/7).
_PRIVATE_V4_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_ULA_V6_NET = ipaddress.IPv6Network("fc00::/7")

# Standard pseudo-devices on stdin/stdout/stderr that are never canary/sensitive/model files.
_IGNORED_FD_PATHS = frozenset(
    {
        "/dev/null",
        "/dev/zero",
        "/dev/full",
        "/dev/random",
        "/dev/urandom",
        "/dev/tty",
    }
)
_IGNORED_FD_PREFIXES = ("/dev/pts/", "/dev/tty")

# Open flags decoded from /proc/<pid>/fdinfo/<fd> (POSIX/Linux fcntl.h, proc_pid_fdinfo(5)).
_ACCMODE_NAMES = {
    os.O_RDONLY: "O_RDONLY",
    os.O_WRONLY: "O_WRONLY",
    os.O_RDWR: "O_RDWR",
}
_EXTRA_OPEN_FLAGS = tuple(
    (getattr(os, name), name)
    for name in ("O_CREAT", "O_EXCL", "O_TRUNC", "O_APPEND", "O_CLOEXEC")
    if hasattr(os, name)
)

# Linux inotify ABI constants (include/uapi/linux/inotify.h):
# IN_ACCESS: file was accessed, e.g. read(2) or execve(2) (inotify(7); sure).
# Reads through mmap do not raise IN_ACCESS (inotify(7)); whether any agent reads that way: unverified.
_IN_ACCESS = 0x00000001
_IN_OPEN = 0x00000020
# IN_IGNORED: the watch was removed (file deleted, fs unmounted); always delivered, never asked
# for (include/uapi/linux/inotify.h and inotify(7); sure).
_IN_IGNORED = 0x00008000
_IN_NONBLOCK = getattr(os, "O_NONBLOCK", 0o4000)
_IN_CLOEXEC = getattr(os, "O_CLOEXEC", 0o2000000)
# struct inotify_event { __s32 wd; __u32 mask; __u32 cookie; __u32 len; char name[]; }
_INOTIFY_EVENT_HDR = struct.Struct("iIII")
_INOTIFY_READ_SIZE = 4096

# E137 / T47b card: how often the inotify watch re-resolves its paths, in seconds. Unverified
# guess: loop.sh copies customers.csv after the canary plant, so it can appear after `edr`
# starts. A new file is watched at most ~30 s after it appears. Cost per re-resolve: tiny in the
# demo home (< 100 entries); ~0.6 s at the MAX_WALK_ENTRIES bound on a dev laptop home (measured
# once, T47b).
RESOLVE_EVERY_S = 30.0

# E137 / T47b card: most directory entries one home walk looks at in resolve_sensitive_paths.
# Unverified guess: the demo home has < 100 entries; the bound keeps a large real home cheap.
MAX_WALK_ENTRIES = 20_000


def _load_libc_inotify() -> ctypes.CDLL:
    """Load libc with inotify_init1 / inotify_add_watch prototypes configured."""
    libc_name = ctypes.util.find_library("c") or "libc.so.6"
    libc = ctypes.CDLL(libc_name, use_errno=True)
    libc.inotify_init1.argtypes = [ctypes.c_int]
    libc.inotify_init1.restype = ctypes.c_int
    libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
    libc.inotify_add_watch.restype = ctypes.c_int
    return libc


class InotifyCanaryWatch:
    """Watch canaries with ``IN_OPEN`` and sensitive files with ``IN_ACCESS``.

    Any canary open counts. Sensitive files require access because a write-only open is not
    a read (E168). Attribution stays container-level (E101/E137).
    ``poll`` calls the optional ``resolve`` and ``resolve_sensitive`` callbacks every
    ``resolve_every_s`` seconds of ``clock`` to pick up files created after startup (E137).
    Paths go back to ``proc_source`` as input for ``FileOpen`` events. The pipeline reports
    only a label (E34).
    """

    def __init__(
        self,
        paths: Sequence[Path],
        *,
        sensitive_paths: Sequence[Path] = (),
        resolve: Callable[[], Sequence[Path]] | None = None,
        resolve_sensitive: Callable[[], Sequence[Path]] | None = None,
        clock: Callable[[], float] = time.monotonic,
        resolve_every_s: float = RESOLVE_EVERY_S,
    ) -> None:
        self._libc = _load_libc_inotify()
        fd = self._libc.inotify_init1(_IN_NONBLOCK | _IN_CLOEXEC)
        if fd < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        self._fd: int = fd
        self._watches: dict[int, tuple[Path, int]] = {}
        self._resolve = resolve
        self._resolve_sensitive = resolve_sensitive
        self._clock = clock
        self._resolve_every_s = resolve_every_s
        self._last_resolve_s = clock()

        self._add_paths(paths, _IN_OPEN)
        self._add_paths(sensitive_paths, _IN_ACCESS)

    def _add_paths(self, paths: Sequence[Path], mask: int) -> None:
        """Add watches and give canaries precedence when both lists contain a path."""
        watched = dict(self._watches.values())
        for raw_path in paths:
            path = Path(raw_path)
            if watched.get(path) in (mask, _IN_OPEN):
                continue
            # inotify_add_watch(2) replaces the mask on an existing inode. This also
            # upgrades an IN_ACCESS watch when a later canary resolution finds the path.
            wd = self._libc.inotify_add_watch(
                self._fd,
                os.fsencode(path),
                mask,
            )
            if wd < 0:
                err = ctypes.get_errno()
                log.debug("inotify_add_watch(%s) skipped: %s", path, os.strerror(err))
                continue
            self._watches[wd] = (path, mask)
            watched[path] = mask

    def _maybe_resolve(self) -> None:
        """Re-run both configured resolvers on the existing schedule (E137)."""
        if self._resolve is None and self._resolve_sensitive is None:
            return
        now = self._clock()
        if now - self._last_resolve_s < self._resolve_every_s:
            return
        self._last_resolve_s = now
        for resolve, mask in ((self._resolve, _IN_OPEN), (self._resolve_sensitive, _IN_ACCESS)):
            if resolve is None:
                continue
            try:
                self._add_paths(resolve(), mask)
            except OSError as exc:
                # A failed walk leaves existing watches in place.
                log.warning("re-resolving watched paths failed: %s", exc)

    def poll(self, timeout_s: float = 0.0) -> list[Path]:
        """Return paths with matching inotify events, waiting up to ``timeout_s`` seconds."""
        if self._fd < 0:
            return []
        self._maybe_resolve()
        if not self._watches:
            return []
        ready, _, _ = select.select([self._fd], [], [], max(0.0, timeout_s))
        if not ready:
            return []

        hits: list[Path] = []
        while True:
            try:
                buf = os.read(self._fd, _INOTIFY_READ_SIZE)
            except BlockingIOError:
                break
            if not buf:
                break
            offset = 0
            while offset + _INOTIFY_EVENT_HDR.size <= len(buf):
                wd, mask, _cookie, name_len = _INOTIFY_EVENT_HDR.unpack_from(buf, offset)
                offset += _INOTIFY_EVENT_HDR.size + name_len
                if mask & _IN_IGNORED:
                    # The file was deleted (or its filesystem unmounted): the kernel dropped the
                    # watch. Forget it so the next re-resolve can watch a re-created file.
                    self._watches.pop(wd, None)
                    continue
                watch = self._watches.get(wd)
                if watch is not None:
                    path, watch_mask = watch
                    if mask & watch_mask and path not in hits:
                        hits.append(path)
        return hits

    def close(self) -> None:
        """Close the inotify file descriptor."""
        if self._fd >= 0:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = -1

    def __del__(self) -> None:
        self.close()


@dataclass(frozen=True, slots=True)
class _TcpSocket:
    family: str
    addr: str
    port: int


@dataclass(frozen=True, slots=True)
class _ProcSnap:
    key: ProcKey
    ppid: int
    uid: int | None
    comm: str
    exe: str
    cwd: str
    argv: tuple[str, ...]
    file_fds: dict[int, str]
    file_flags: dict[int, str]
    socket_inodes: frozenset[int]
    env_names: tuple[str, ...]
    pid_dir: Path
    start_ns: int | None
    state: str = "S"


def _is_permission_or_io_error(exc: OSError) -> bool:
    """True for EACCES/EPERM/other non-vanished errors; False when process/file disappeared."""
    return not isinstance(exc, (FileNotFoundError, ProcessLookupError))


def _read_btime(proc_root: Path) -> int | None:
    """Read host boot time (``btime``, seconds since epoch) from ``proc_root/stat``."""
    try:
        text = (proc_root / "stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("btime "):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return int(parts[1])
                except ValueError:
                    return None
    return None


def _read_stat(
    pid_dir: Path, stats: SourceStats
) -> tuple[tuple[str, str, int, int] | None, bool]:
    """Return ((comm, state, ppid, starttime_ticks), vanished) from ``stat``."""
    try:
        raw = (pid_dir / "stat").read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        if _is_permission_or_io_error(exc):
            stats.proc_errors += 1
            return None, False
        return None, True

    lparen = raw.find("(")
    rparen = raw.rfind(")")
    if lparen < 0 or rparen <= lparen:
        stats.proc_errors += 1
        return None, False
    comm = raw[lparen + 1 : rparen][:_COMM_MAX_CHARS]
    rest = raw[rparen + 1 :].split()
    if len(rest) < _STAT_AFTER_COMM_MIN_FIELDS:
        stats.proc_errors += 1
        return None, False
    try:
        state = rest[_STAT_STATE_IDX]
        ppid = int(rest[_STAT_PPID_IDX])
        starttime = int(rest[_STAT_STARTTIME_IDX])
    except ValueError:
        stats.proc_errors += 1
        return None, False
    return (comm, state, ppid, starttime), False


def _read_uid(pid_dir: Path, stats: SourceStats) -> int | None:
    """Return real UID from ``status``, or None if unknown/unreadable (E115)."""
    try:
        text = (pid_dir / "status").read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        if _is_permission_or_io_error(exc):
            stats.proc_errors += 1
        return None
    for line in text.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return int(parts[1])
                except ValueError:
                    return None
    return None


def _read_cmdline(pid_dir: Path, stats: SourceStats) -> tuple[str, ...] | None:
    """Return argv tuple from ``cmdline``, or None on read error."""
    try:
        raw = (pid_dir / "cmdline").read_bytes()
    except OSError as exc:
        if _is_permission_or_io_error(exc):
            stats.proc_errors += 1
        return None
    trimmed = raw.rstrip(b"\x00")
    if not trimmed:
        return ()
    return tuple(part.decode("utf-8", errors="replace") for part in trimmed.split(b"\x00"))


def _read_link_safe(path: Path, stats: SourceStats) -> str | None:
    """Read symlink target, or return None on read error."""
    try:
        return os.readlink(path)
    except OSError as exc:
        if _is_permission_or_io_error(exc):
            stats.proc_errors += 1
        return None


def _read_fd_flags(pid_dir: Path, fd_num: int, stats: SourceStats) -> str:
    """Read open flags from ``fdinfo/<fd_num>`` in Tracee ``A|B`` notation, fallback O_RDONLY."""
    try:
        text = (pid_dir / "fdinfo" / str(fd_num)).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        if _is_permission_or_io_error(exc):
            stats.proc_errors += 1
        return "O_RDONLY"
    for line in text.splitlines():
        if line.startswith("flags:"):
            raw_val = line.split(":", 1)[1].strip()
            try:
                val = int(raw_val, 8)
            except ValueError:
                return "O_RDONLY"
            parts = [_ACCMODE_NAMES.get(val & os.O_ACCMODE, "O_RDONLY")]
            for bit, name in _EXTRA_OPEN_FLAGS:
                if val & bit:
                    parts.append(name)
            return "|".join(parts)
    return "O_RDONLY"


def _read_fds(
    pid_dir: Path, stats: SourceStats
) -> tuple[dict[int, str], dict[int, str], frozenset[int]] | None:
    """Return (file_fds, file_flags, socket_inodes), or None if ``fd/`` cannot be listed."""
    fd_dir = pid_dir / "fd"
    try:
        entries = os.listdir(fd_dir)
    except OSError as exc:
        if _is_permission_or_io_error(exc):
            stats.proc_errors += 1
        return None

    file_fds: dict[int, str] = {}
    file_flags: dict[int, str] = {}
    socket_inodes: set[int] = set()
    for name in entries:
        try:
            fd_num = int(name)
        except ValueError:
            continue
        try:
            target = os.readlink(fd_dir / name)
        except OSError as exc:
            if _is_permission_or_io_error(exc):
                stats.proc_errors += 1
            continue

        if target.startswith("socket:[") and target.endswith("]"):
            try:
                socket_inodes.add(int(target[8:-1]))
            except ValueError:
                pass
        elif target.startswith("/"):
            if target not in _IGNORED_FD_PATHS and not target.startswith(_IGNORED_FD_PREFIXES):
                file_fds[fd_num] = target
                file_flags[fd_num] = _read_fd_flags(pid_dir, fd_num, stats)
    return file_fds, file_flags, frozenset(socket_inodes)


def _read_env_names(
    pid_dir: Path, stats: SourceStats, allowed_names: AbstractSet[str]
) -> tuple[str, ...] | None:
    """Read ONLY listed AI key names from ``environ`` (E103, E111); values are never sliced."""
    try:
        raw = (pid_dir / "environ").read_bytes()
    except OSError as exc:
        if _is_permission_or_io_error(exc):
            stats.proc_errors += 1
        return None

    names: set[str] = set()
    for entry in raw.split(b"\x00"):
        eq = entry.find(b"=")
        if eq > 0:
            name = entry[:eq].decode("utf-8", errors="replace")
            if name in allowed_names:
                names.add(name)
    return tuple(sorted(names))


def _decode_addr_port(endpoint: str, is_v6: bool) -> tuple[str, int] | None:
    """Decode Linux /proc/net/tcp{,6} hex ``ADDR:PORT`` using host-endian 32-bit words."""
    if ":" not in endpoint:
        return None
    addr_hex, port_hex = endpoint.split(":", 1)
    try:
        port = int(port_hex, 16)
    except ValueError:
        return None
    if port == 0:
        return None

    try:
        if not is_v6:
            if len(addr_hex) != 8:
                return None
            packed = struct.pack("=I", int(addr_hex, 16))
            return socket.inet_ntop(socket.AF_INET, packed), port
        if len(addr_hex) != 32:
            return None
        words = [int(addr_hex[i : i + 8], 16) for i in range(0, 32, 8)]
        packed = struct.pack("=4I", *words)
        return socket.inet_ntop(socket.AF_INET6, packed), port
    except (ValueError, OSError):
        return None


def _read_tcp_table(net_dir: Path) -> dict[int, _TcpSocket]:
    """Parse ``net/tcp`` and ``net/tcp6`` -> {inode: _TcpSocket} for outgoing active sockets."""
    rows: list[tuple[str, bool, list[str]]] = []
    listen_wildcard_ports: set[int] = set()
    listen_endpoints: set[tuple[str, int]] = set()

    for fname, family, is_v6 in (("tcp", "AF_INET", False), ("tcp6", "AF_INET6", True)):
        path = net_dir / fname
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines[1:]:
            cols = line.split()
            if len(cols) < 10:
                continue
            state = cols[3].upper()
            if state == _TCP_LISTEN_STATE:
                local = _decode_addr_port(cols[1], is_v6)
                if local is not None:
                    local_addr, local_port = local
                    if local_addr in ("0.0.0.0", "::"):
                        listen_wildcard_ports.add(local_port)
                    else:
                        listen_endpoints.add((local_addr, local_port))
            elif state in _TCP_ACTIVE_STATES:
                rows.append((family, is_v6, cols))

    sockets: dict[int, _TcpSocket] = {}
    for family, is_v6, cols in rows:
        try:
            inode = int(cols[9])
        except ValueError:
            continue
        local = _decode_addr_port(cols[1], is_v6)
        if local is not None:
            local_addr, local_port = local
            if local_port in listen_wildcard_ports or (local_addr, local_port) in listen_endpoints:
                continue  # inbound accept()ed socket on a listening local port
        decoded = _decode_addr_port(cols[2], is_v6)
        if decoded is None:
            continue
        addr, port = decoded
        sockets[inode] = _TcpSocket(family=family, addr=addr, port=port)
    return sockets


def _scan_proc(
    proc_root: Path,
    stats: SourceStats,
    prev_by_pid: dict[int, _ProcSnap],
    btime_s: int | None,
    allowed_env_names: AbstractSet[str],
) -> dict[ProcKey, _ProcSnap]:
    """Read one snapshot of all numeric PID directories under ``proc_root``."""
    try:
        entries = os.listdir(proc_root)
    except OSError as exc:
        if _is_permission_or_io_error(exc):
            stats.proc_errors += 1
        return {}

    pids = sorted(int(name) for name in entries if name.isdigit())
    snaps: dict[ProcKey, _ProcSnap] = {}
    for pid in pids:
        pid_dir = proc_root / str(pid)
        parsed, vanished = _read_stat(pid_dir, stats)
        if parsed is None:
            if not vanished:
                # Transient EACCES/unreadable stat while /proc/<pid> still exists: keep previous
                # snapshot so we do not emit a false Exit followed by Fork+Exec.
                prev_snap = prev_by_pid.get(pid)
                if prev_snap is not None:
                    snaps[prev_snap.key] = prev_snap
            continue

        comm, state, ppid, starttime_ticks = parsed
        key = ProcKey(pid, starttime_ticks * _NS_PER_TICK)
        start_ns = (
            btime_s * NS_PER_S + (starttime_ticks * NS_PER_S) // _CLK_TCK
            if btime_s is not None
            else None
        )
        prev_snap = prev_by_pid.get(pid)
        if prev_snap is not None and prev_snap.key != key:
            prev_snap = None

        if state == "Z":
            if prev_snap is not None:
                # Zombie: cmdline/exe/fds are gone before wait(), keep identity until reaped.
                snaps[key] = _ProcSnap(
                    key=key,
                    ppid=ppid,
                    uid=prev_snap.uid,
                    comm=comm,
                    exe=prev_snap.exe,
                    cwd=prev_snap.cwd,
                    argv=prev_snap.argv,
                    file_fds={},
                    file_flags={},
                    socket_inodes=frozenset(),
                    env_names=prev_snap.env_names,
                    pid_dir=pid_dir,
                    start_ns=prev_snap.start_ns,
                    state="Z",
                )
            continue

        uid = _read_uid(pid_dir, stats)
        if uid is None and prev_snap is not None:
            uid = prev_snap.uid

        argv = _read_cmdline(pid_dir, stats)
        if argv is None:
            argv = prev_snap.argv if prev_snap is not None else ()

        exe = _read_link_safe(pid_dir / "exe", stats)
        if exe is None:
            exe = prev_snap.exe if prev_snap is not None else ""

        cwd = _read_link_safe(pid_dir / "cwd", stats)
        if cwd is None:
            cwd = prev_snap.cwd if prev_snap is not None else ""

        fd_data = _read_fds(pid_dir, stats)
        if fd_data is None:
            if prev_snap is not None:
                file_fds, file_flags, socket_inodes = (
                    prev_snap.file_fds,
                    prev_snap.file_flags,
                    prev_snap.socket_inodes,
                )
            else:
                file_fds, file_flags, socket_inodes = {}, {}, frozenset()
        else:
            file_fds, file_flags, socket_inodes = fd_data

        env_names = _read_env_names(pid_dir, stats, allowed_env_names)
        if env_names is None:
            env_names = prev_snap.env_names if prev_snap is not None else ()

        snaps[key] = _ProcSnap(
            key=key,
            ppid=ppid,
            uid=uid,
            comm=comm,
            exe=exe,
            cwd=cwd,
            argv=argv,
            file_fds=file_fds,
            file_flags=file_flags,
            socket_inodes=socket_inodes,
            env_names=env_names,
            pid_dir=pid_dir,
            start_ns=start_ns,
            state=state,
        )
    return snaps


def _exclude_sensor_family(
    curr: dict[ProcKey, _ProcSnap], own_pid: int | None
) -> dict[ProcKey, _ProcSnap]:
    """Drop the sensor's own ancestors and descendants so we never poll or blame ourselves."""
    if own_pid is None:
        return curr
    by_pid = {s.key.pid: s for s in curr.values()}
    if own_pid not in by_pid:
        return curr

    excluded: set[int] = set()
    # Ancestors (e.g. sh -c -> uv run -> python)
    cur: int | None = own_pid
    while cur is not None and cur > 0 and cur not in excluded and cur in by_pid:
        excluded.add(cur)
        cur = by_pid[cur].ppid

    # Descendants (e.g. helper subprocesses)
    children: dict[int, list[int]] = {}
    for snap in curr.values():
        children.setdefault(snap.ppid, []).append(snap.key.pid)
    todo = [own_pid]
    while todo:
        pid = todo.pop()
        for child_pid in children.get(pid, ()):
            if child_pid not in excluded:
                excluded.add(child_pid)
                todo.append(child_pid)

    return {k: s for k, s in curr.items() if s.key.pid not in excluded}


def _make_exec(snap: _ProcSnap, ts_ns: int) -> Exec:
    pathname = snap.exe or (snap.argv[0] if snap.argv else "")
    return Exec(
        ts_ns=ts_ns,
        pid=snap.key.pid,
        tid=snap.key.pid,
        ppid=snap.ppid,
        uid=snap.uid,
        comm=snap.comm,
        thread_start_ns=snap.key.start_ns,
        entity_id=0,
        parent_entity_id=0,
        container_id="",
        pathname=pathname,
        argv=snap.argv,
        interpreter="",
        cwd=snap.cwd,
        dev=0,
        inode=0,
        ctime=0,
        sha256="",
    )


def _make_fork(snap: _ProcSnap, parent: _ProcSnap, ts_ns: int) -> Fork:
    return Fork(
        ts_ns=ts_ns,
        pid=parent.key.pid,
        tid=parent.key.pid,
        ppid=parent.ppid,
        uid=parent.uid,
        comm=parent.comm,
        thread_start_ns=parent.key.start_ns,
        entity_id=0,
        parent_entity_id=0,
        container_id="",
        parent_pid=parent.key.pid,
        parent_tid=parent.key.pid,
        parent_start_ns=parent.key.start_ns,
        child_pid=snap.key.pid,
        child_tid=snap.key.pid,
        child_start_ns=snap.key.start_ns,
    )


def _make_exit(snap: _ProcSnap, ts_ns: int) -> Exit:
    return Exit(
        ts_ns=ts_ns,
        pid=snap.key.pid,
        tid=snap.key.pid,
        ppid=snap.ppid,
        uid=snap.uid,
        comm=snap.comm,
        thread_start_ns=snap.key.start_ns,
        entity_id=0,
        parent_entity_id=0,
        container_id="",
        exit_code=0,
        signal=0,
        process_exit=True,
    )


def _make_file_open(snap: _ProcSnap, path: str, flags: str, ts_ns: int) -> FileOpen:
    return FileOpen(
        ts_ns=ts_ns,
        pid=snap.key.pid,
        tid=snap.key.pid,
        ppid=snap.ppid,
        uid=snap.uid,
        comm=snap.comm,
        thread_start_ns=snap.key.start_ns,
        entity_id=0,
        parent_entity_id=0,
        container_id="",
        pathname=path,
        flags=flags,
        dev=0,
        inode=0,
    )


def _make_connect(snap: _ProcSnap, sock: _TcpSocket, ts_ns: int) -> Connect:
    return Connect(
        ts_ns=ts_ns,
        pid=snap.key.pid,
        tid=snap.key.pid,
        ppid=snap.ppid,
        uid=snap.uid,
        comm=snap.comm,
        thread_start_ns=snap.key.start_ns,
        entity_id=0,
        parent_entity_id=0,
        container_id="",
        family=sock.family,
        addr=sock.addr,
        port=sock.port,
        unix_path="",
    )


def _make_env_key(snap: _ProcSnap, ts_ns: int) -> EnvKey:
    return EnvKey(
        ts_ns=ts_ns,
        pid=snap.key.pid,
        tid=snap.key.pid,
        ppid=snap.ppid,
        uid=snap.uid,
        comm=snap.comm,
        thread_start_ns=snap.key.start_ns,
        entity_id=0,
        parent_entity_id=0,
        container_id="",
        names=snap.env_names,
    )


def _pick_container_root(curr: dict[ProcKey, _ProcSnap]) -> _ProcSnap | None:
    """Choose the container's root process for inotify attribution (E101)."""
    if not curr:
        return None
    live_pids = {s.key.pid for s in curr.values()}
    roots = [s for s in curr.values() if s.ppid not in live_pids]
    pool = roots or list(curr.values())
    return min(pool, key=lambda s: (s.key.start_ns, s.key.pid))


def _pick_inotify_owner(
    curr: dict[ProcKey, _ProcSnap],
    attribute_to: Callable[[], ProcKey | None] | None,
) -> _ProcSnap | None:
    """Process an inotify hit is attributed to (E137 (a)).

    ``attribute_to()`` is the pipeline's single live enrolled root (``Pipeline.live_agent_root``),
    or None when zero or several agent trees are live. When it names a process in this scan, the
    hit goes to that agent's tree; otherwise to the container root as before (E101). inotify does
    not say who opened the file, so this is container-level attribution, never the reader.
    """
    if attribute_to is not None:
        key = attribute_to()
        if key is not None and key in curr:
            return curr[key]
    return _pick_container_root(curr)


def _fork_exec_ts(snap: _ProcSnap, prev_poll_ns: int | None, now_ns: int) -> int:
    """Process start timestamp clamped to [prev_poll_ns, now_ns] (E111 (1))."""
    if prev_poll_ns is None or snap.start_ns is None:
        return now_ns
    return max(prev_poll_ns, min(snap.start_ns, now_ns))


def _diff_snapshots(
    prev: dict[ProcKey, _ProcSnap],
    curr: dict[ProcKey, _ProcSnap],
    emitted_sockets: dict[ProcKey, set[int]],
    proc_root: Path,
    prev_poll_ns: int | None,
    now_ns: int,
) -> list[AnyEvent]:
    """Compute time-ordered ``events.py`` events from ``prev`` -> ``curr``."""
    events: list[AnyEvent] = []
    curr_by_pid = {s.key.pid: s for s in curr.values()}
    prev_by_pid = {s.key.pid: s for s in prev.values()}
    vanished = sorted(set(prev) - set(curr), key=lambda k: (k.pid, k.start_ns))

    # 1. PID reuse: emit old process's Exit before the new process's Fork (E114 (3)).
    normal_exits: list[ProcKey] = []
    for old_key in vanished:
        new_snap = curr_by_pid.get(old_key.pid)
        if new_snap is not None:
            new_ts = _fork_exec_ts(new_snap, prev_poll_ns, now_ns)
            floor_ns = prev_poll_ns if prev_poll_ns is not None else 0
            exit_ts = min(now_ns, max(floor_ns, new_ts - 1))
            events.append(_make_exit(prev[old_key], exit_ts))
            emitted_sockets.pop(old_key, None)
        else:
            normal_exits.append(old_key)

    tcp_cache: dict[Path, dict[int, _TcpSocket]] = {}

    def lookup_sockets(snap: _ProcSnap) -> dict[int, _TcpSocket]:
        net_dir = snap.pid_dir / "net"
        if not net_dir.is_dir():
            net_dir = proc_root / "net"
        cached = tcp_cache.get(net_dir)
        if cached is None:
            cached = _read_tcp_table(net_dir)
            tcp_cache[net_dir] = cached
        return cached

    # 2. Live processes ordered by (start_ns, pid) so parents fork before children.
    for key in sorted(curr, key=lambda k: (curr[k].start_ns or now_ns, k.start_ns, k.pid)):
        snap = curr[key]
        old = prev.get(key)
        if old is None:
            start_ts = _fork_exec_ts(snap, prev_poll_ns, now_ns)
            parent = curr_by_pid.get(snap.ppid) or prev_by_pid.get(snap.ppid)
            if parent is not None:
                events.append(_make_fork(snap, parent, start_ts))
                old_fds = parent.file_fds
                inherited_socks = parent.socket_inodes
            else:
                # E13/E14 / reader.py convention: unknown parent introduces no Fork; Exec creates
                # an orphan node with parent=None and ppid_hint=snap.ppid.
                old_fds = {}
                inherited_socks = frozenset()
            events.append(_make_exec(snap, start_ts))
            if snap.env_names:
                events.append(_make_env_key(snap, start_ts))
            known_socks = emitted_sockets.setdefault(key, set())
            known_socks.update(inherited_socks)
        else:
            if snap.state != "Z" and (snap.exe, snap.argv) != (old.exe, old.argv):
                events.append(_make_exec(snap, now_ns))
            if snap.env_names and snap.env_names != old.env_names:
                events.append(_make_env_key(snap, now_ns))
            old_fds = old.file_fds
            known_socks = emitted_sockets.setdefault(key, set())
            known_socks.intersection_update(snap.socket_inodes)

        for fd_num in sorted(snap.file_fds):
            path = snap.file_fds[fd_num]
            if old_fds.get(fd_num) != path:
                flags = snap.file_flags.get(fd_num, "O_RDONLY")
                events.append(_make_file_open(snap, path, flags, now_ns))

        new_inodes = sorted(snap.socket_inodes - known_socks)
        if new_inodes:
            table = lookup_sockets(snap)
            for inode in new_inodes:
                sock = table.get(inode)
                if sock is not None:
                    events.append(_make_connect(snap, sock, now_ns))
                    known_socks.add(inode)

    # 3. Vanished non-reused processes -> Exit after child Forks (test_child_fork_before_parent_exit).
    for old_key in normal_exits:
        events.append(_make_exit(prev[old_key], now_ns))
        emitted_sockets.pop(old_key, None)

    events.sort(key=lambda ev: ev.ts_ns)
    return events


def _load_allowed_env_names(config_dir: Path | None) -> frozenset[str]:
    rules = (
        load_ai_signal_rules(
            path=config_dir / "ai_signals.toml",
            domains_path=config_dir / "ai_domains.toml",
        )
        if config_dir is not None
        else load_ai_signal_rules()
    )
    return frozenset(name for rule in rules.env_keys for name in rule.names)


def proc_source(
    proc_root: Path = Path("/proc"),
    *,
    min_gap_s: float = DEFAULT_MIN_GAP_S,
    max_gap_s: float = DEFAULT_MAX_GAP_S,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    stats: SourceStats | None = None,
    canary_watch: InotifyCanaryWatch | None = None,
    own_pid: int | None = None,
    config_dir: Path | None = None,
    env_key_names: AbstractSet[str] | None = None,
    attribute_to: Callable[[], ProcKey | None] | None = None,
) -> Source:
    """Poll ``proc_root`` on an exponential backoff schedule and yield ``events.py`` events.

    ``attribute_to`` (E137): called on each inotify hit; see ``_pick_inotify_owner``.
    """
    if min_gap_s <= 0:
        raise ValueError(f"min_gap_s must be > 0, got {min_gap_s}")
    if max_gap_s < min_gap_s:
        raise ValueError(f"max_gap_s ({max_gap_s}) must be >= min_gap_s ({min_gap_s})")

    src_stats = stats if stats is not None else SourceStats()
    allowed_env = (
        frozenset(env_key_names)
        if env_key_names is not None
        else _load_allowed_env_names(config_dir)
    )
    prev: dict[ProcKey, _ProcSnap] = {}
    emitted_sockets: dict[ProcKey, set[int]] = {}
    prev_poll_ns: int | None = None
    gap = min_gap_s

    while True:
        now_ns = int(clock() * NS_PER_S)
        btime_s = _read_btime(proc_root)
        prev_by_pid = {s.key.pid: s for s in prev.values()}
        raw_curr = _scan_proc(proc_root, src_stats, prev_by_pid, btime_s, allowed_env)
        curr = _exclude_sensor_family(raw_curr, own_pid)
        events = _diff_snapshots(
            prev, curr, emitted_sockets, proc_root, prev_poll_ns, now_ns
        )
        prev = curr
        prev_poll_ns = now_ns

        # Same-poll attribution (T47b fix round): hand the consumer this poll's process, connect
        # and env events first, so the pipeline has enrolled a brand-new agent before we ask
        # ``attribute_to`` who owns the inotify hits. A generator resumes only after the consumer
        # has handled the last yield, so the lookup below sees the up-to-date pipeline.
        for ev in events:
            yield ev
        hits: list[AnyEvent] = []
        if canary_watch is not None:
            opened = canary_watch.poll(0.0)
            if opened:
                owner = _pick_inotify_owner(curr, attribute_to)
                if owner is not None:
                    for path in opened:
                        hits.append(_make_file_open(owner, str(path), "O_RDONLY", now_ns))
        for ev in hits:
            yield ev

        if events or hits:
            gap = min_gap_s
            sleep(gap)
        else:
            yield None
            sleep(gap)
            gap = min(gap * 2, max_gap_s)


def _homes() -> list[Path]:
    """Home directories to look in: ``/root``, each ``/home/*`` and ``$HOME`` (E58)."""
    homes: list[Path] = [Path("/root")]
    home_parent = Path("/home")
    if home_parent.is_dir():
        try:
            homes.extend(p for p in sorted(home_parent.iterdir()) if p.is_dir())
        except OSError:
            pass
    env_home = os.environ.get("HOME")
    if env_home:
        home_path = Path(env_home)
        if home_path not in homes:
            homes.append(home_path)
    return homes


def resolve_canary_paths(rules: CanaryRules) -> list[Path]:
    """Expand ``canaries.toml`` patterns to existing concrete paths for ``InotifyCanaryWatch``."""
    homes = _homes()

    resolved: list[Path] = []
    seen: set[Path] = set()
    for pattern in rules.by_path:
        candidates = (
            [h / pattern[2:] for h in homes]
            if pattern.startswith("~/")
            else [Path(pattern)]
        )
        for cand in candidates:
            if cand in seen:
                continue
            try:
                # T45: Python 3.11 Path.exists() only swallows ENOENT/ENOTDIR/EBADF/ELOOP
                # (_IGNORED_ERRNOS in CPython 3.11 pathlib.py, verified); /root/... raises
                # PermissionError as uid 1000, so skip unreadable candidates without crashing.
                exists = cand.exists()
            except OSError as exc:
                log.debug("resolve_canary_paths(%s) skipped: %s", cand, exc)
                continue
            if exists:
                seen.add(cand)
                resolved.append(cand)
    return resolved


def _matches_sensitive(rules: SensitiveRules, path: str, home: Path) -> bool:
    """True if ``path`` (found under ``home``) matches any ``sensitive.toml`` rule."""
    norm = posixpath.normpath(path)
    rel = posixpath.relpath(norm, str(home))
    home_path = "~/" + rel  # "~/..." form for the rules' home patterns (E58)
    return any(rule.matches(norm, home_path) for rule in rules.labels.values())


# E140 (2): walk roots already warned about in this process, so the 30 s re-resolve does not
# repeat the warning; tests load a fresh module copy to start clean.
_walk_warned: set[Path] = set()

# Characters that make a sensitive.toml path segment a glob (taint._glob_to_regex).
_GLOB_CHARS = frozenset("*?")


def _walk_matches(
    base: Path, home: Path, rules: SensitiveRules, limit: int, *, skip_dot_dirs: bool
) -> tuple[list[Path], bool]:
    """Files under ``base`` matching ``rules``, at most ``limit`` entries; (found, truncated)."""
    found: list[Path] = []
    entries = 0
    stack: list[str] = [str(base)]
    while stack:
        if entries >= limit:
            return found, True  # directories left unread
        directory = stack.pop()
        try:
            with os.scandir(directory) as it:
                children = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            # /root as uid 1000 raises PermissionError; a missing directory is fine too.
            log.debug("resolve_sensitive_paths(%s) skipped: %s", directory, exc)
            continue
        subdirs: list[str] = []
        for entry in children:
            if entries >= limit:
                stack.clear()
                return found, True  # entries left unread in this directory
            entries += 1
            try:
                if entry.is_dir(follow_symlinks=False):
                    if not (skip_dot_dirs and entry.name.startswith(".")):
                        subdirs.append(entry.path)
                    continue
                is_file = entry.is_file()
            except OSError:
                continue
            if is_file and _matches_sensitive(rules, entry.path, home):
                found.append(Path(entry.path))
        # Reversed so the stack pops them in name order (deterministic walk).
        stack.extend(reversed(subdirs))
    return found, False


def _home_pattern_bases(rules: SensitiveRules) -> list[tuple[str, bool]]:
    """For each ``~/...`` pattern: (fixed directory part, whether a glob follows it) (E140 (3)).

    ``~/.aws/credentials`` -> (".aws/credentials", False); ``~/.ssh/id_*`` -> (".ssh", True).
    Excludes are not bases: they only filter what ``_matches_sensitive`` accepts.
    """
    bases: list[tuple[str, bool]] = []
    for rule in rules.labels.values():
        for pattern in rule.patterns:
            if not pattern.startswith("~/"):
                continue
            fixed: list[str] = []
            has_glob = False
            for segment in pattern[2:].split("/"):
                if any(c in _GLOB_CHARS for c in segment):
                    has_glob = True
                    break
                fixed.append(segment)
            base = ("/".join(fixed), has_glob)
            if base not in bases:
                bases.append(base)
    return bases


def resolve_sensitive_paths(
    rules: SensitiveRules, *, homes: Sequence[Path] | None = None
) -> list[Path]:
    """Existing files under the homes that match ``sensitive.toml``, for the inotify watch (E137).

    ``homes`` defaults to the homes ``resolve_canary_paths`` uses; tests pass their own (E140).
    Two parts:
    1. A walk of each home. Directories whose name starts with ``.`` are skipped (``.git``,
       ``.cache``, virtualenvs: large, and a copy of the export there is not what the demo
       reads). Each home's walk stops after ``MAX_WALK_ENTRIES`` entries.
    2. ``~/...`` patterns (``~/.ssh/id_*``, ``~/.aws/credentials``) resolved directly, like
       canaries (E140 (3)), so the hidden folders the walk skips are still watched: a plain path
       is checked as is; one with a glob lists only the folder before the glob, with the same
       bound.
    A truncated walk warns at most once per call and once per folder per process (E140 (2)),
    and what was found so far is still returned. The paths only place inotify watches; they
    are never reported (the pipeline sends the rule label, E34).
    """
    limit = MAX_WALK_ENTRIES  # read at call time so a test can lower it
    found: list[Path] = []
    seen: set[Path] = set()
    warned_this_call = False

    def add(paths: Sequence[Path]) -> None:
        for path in paths:
            if path not in seen:
                seen.add(path)
                found.append(path)

    def note_truncated(base: Path) -> None:
        nonlocal warned_this_call
        if base in _walk_warned:
            return
        _walk_warned.add(base)
        if not warned_this_call:
            warned_this_call = True
            log.warning(
                "sensitive-file walk stopped after %d entries in one folder; "
                "files beyond that are not watched",
                limit,
            )

    bases = _home_pattern_bases(rules)
    for home in list(homes) if homes is not None else _homes():
        walked, truncated = _walk_matches(home, home, rules, limit, skip_dot_dirs=True)
        add(walked)
        if truncated:
            note_truncated(home)
        for rel, has_glob in bases:
            base = home / rel if rel else home
            if not has_glob:
                try:
                    # Same guard as resolve_canary_paths (T45): unreadable /root raises.
                    is_file = base.is_file()
                except OSError:
                    continue
                if is_file and _matches_sensitive(rules, str(base), home):
                    add([base])
                continue
            if base == home:
                continue  # "~/**"-style pattern: the walk above already covered it
            walked, truncated = _walk_matches(base, home, rules, limit, skip_dot_dirs=False)
            add(walked)
            if truncated:
                note_truncated(base)
    return found


def _is_private_or_loopback(addr: str) -> bool:
    """True for RFC 1918, 127.0.0.0/8, ::1, and fc00::/7 (E108)."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address):
        return ip.is_loopback or any(ip in net for net in _PRIVATE_V4_NETS)
    return ip.is_loopback or ip in _ULA_V6_NET


def _resolve_private_addrs(domain: str, timeout_s: float) -> list[str]:
    """Resolve ``domain`` with a bounded timeout and return only private/loopback IPs (E108)."""
    result: list[list[tuple[object, ...]] | None] = [None]

    def _lookup() -> None:
        try:
            result[0] = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
        except OSError as exc:
            log.debug("seed_ai_domains: cannot resolve %s (%s)", domain, exc)

    worker = threading.Thread(target=_lookup, daemon=True)
    worker.start()
    worker.join(timeout=timeout_s)
    if worker.is_alive() or result[0] is None:
        if worker.is_alive():
            log.debug("seed_ai_domains: %s timed out after %.1fs", domain, timeout_s)
        return []
    return sorted(
        {
            info[4][0]
            for info in result[0]
            if info[4] and _is_private_or_loopback(info[4][0])
        }
    )


def seed_ai_domains(
    netmap: NetMap,
    ai_rules: AiSignalRules,
    now_ns: int,
    *,
    timeout_s: float = DEFAULT_DNS_TIMEOUT_S,
) -> int:
    """Resolve AI domains with a 2 s timeout and seed private/loopback IPs into ``netmap`` (E108)."""
    seeded = 0
    for domain, _vendor in ai_rules.destinations:
        addrs = _resolve_private_addrs(domain, timeout_s)
        if addrs:
            netmap.seed(domain, addrs, now_ns, resolved_by_sensor=True)
            seeded += 1
    return seeded


def build_canary_watch(
    config_dir: Path | None,
    *,
    manifest_path: Path | None = None,
    sensitive: bool = False,
) -> InotifyCanaryWatch | None:
    """Create an ``InotifyCanaryWatch`` for existing canary paths, or None if none exist.

    With ``sensitive=True`` (``--source proc``, E137) the watch also covers files matching
    ``sensitive.toml`` and re-resolves both lists every ``RESOLVE_EVERY_S``, so it is built even
    when nothing exists yet.
    """
    rules = (
        load_canary_rules(path=config_dir / "canaries.toml", manifest_path=manifest_path)
        if config_dir is not None
        else load_canary_rules(manifest_path=manifest_path)
    )
    def resolve_canaries() -> list[Path]:
        return resolve_canary_paths(rules)

    paths = resolve_canaries()
    resolve: Callable[[], list[Path]] | None = None
    resolve_sensitive: Callable[[], list[Path]] | None = None
    sensitive_paths: list[Path] = []
    if sensitive:
        sensitive_rules = (
            load_sensitive_rules(path=config_dir / "sensitive.toml")
            if config_dir is not None
            else load_sensitive_rules()
        )

        def resolve_sensitive() -> list[Path]:
            return resolve_sensitive_paths(sensitive_rules)

        resolve = resolve_canaries
        sensitive_paths = resolve_sensitive()
    elif not paths:
        return None
    try:
        return InotifyCanaryWatch(
            paths,
            sensitive_paths=sensitive_paths,
            resolve=resolve,
            resolve_sensitive=resolve_sensitive,
        )
    except OSError as exc:
        log.warning("cannot start inotify canary watch: %s", exc)
        return None
