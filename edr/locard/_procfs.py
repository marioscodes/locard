"""Shared Linux ``/proc`` parsing helpers for ``procsource``, ``response``, and ``sources``.

All three modules read ``/proc/<pid>/stat``, ``/proc/stat`` ``btime``, or numeric PID
directories. Centralising the parsing here guarantees identical ``starttime`` tick-to-ns
rounding across process-tree keys and freezer verification (E113).
"""

from __future__ import annotations

import os
from pathlib import Path

from locard.report import NS_PER_SECOND

DEFAULT_PROC_ROOT = Path("/proc")

# proc_pid_stat(5): field 2 is `(comm)` which may contain spaces or ')'. After the last ')',
# tokens start at field 3 (`state`, index 0), so field 4 (`ppid`) is index 1 and field 22
# (`starttime` in clock ticks since boot) is index 19. Verified on /proc/self/stat.
_STAT_STATE_IDX = 0
_STAT_PPID_IDX = 1
_STAT_STARTTIME_IDX = 19
_STAT_MIN_FIELDS_AFTER_COMM = 20

# Linux /proc/<pid>/stat clock ticks per second (POSIX sysconf SC_CLK_TCK; 100 Hz fallback).
try:
    CLK_TCK = int(os.sysconf("SC_CLK_TCK"))
except (AttributeError, ValueError, OSError):
    CLK_TCK = 100


def read_btime_s(proc_root: Path = DEFAULT_PROC_ROOT) -> int | None:
    """Read system boot time (``btime``, seconds since Unix epoch) from ``proc_root/stat``."""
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


def parse_stat_comm(raw: str) -> str | None:
    """Extract the ``(comm)`` field from ``/proc/<pid>/stat`` text, or None if malformed."""
    lparen = raw.find("(")
    rparen = raw.rfind(")")
    if lparen < 0 or rparen <= lparen:
        return None
    return raw[lparen + 1 : rparen]


def parse_stat_text(
    raw: str, *, comm_max_chars: int | None = None
) -> tuple[str, str, int, int] | None:
    """Parse ``/proc/<pid>/stat`` text into ``(comm, state, ppid, starttime_ticks)``."""
    lparen = raw.find("(")
    rparen = raw.rfind(")")
    if lparen < 0 or rparen <= lparen:
        return None
    comm = raw[lparen + 1 : rparen]
    if comm_max_chars is not None:
        comm = comm[:comm_max_chars]
    fields = raw[rparen + 1 :].split()
    if len(fields) < _STAT_MIN_FIELDS_AFTER_COMM:
        return None
    try:
        state = fields[_STAT_STATE_IDX]
        ppid = int(fields[_STAT_PPID_IDX])
        starttime_ticks = int(fields[_STAT_STARTTIME_IDX])
    except ValueError:
        return None
    return comm, state, ppid, starttime_ticks


def ticks_to_boot_ns(starttime_ticks: int, clk_tck: int = CLK_TCK) -> int:
    """Convert ``starttime`` ticks to boot-relative ns, rounding ns-per-tick first (E113)."""
    return starttime_ticks * (NS_PER_SECOND // clk_tck)


def ticks_to_epoch_ns(btime_s: int, starttime_ticks: int, clk_tck: int = CLK_TCK) -> int:
    """Convert ``btime`` + ``starttime`` ticks to Unix-epoch nanoseconds."""
    return btime_s * NS_PER_SECOND + (starttime_ticks * NS_PER_SECOND) // clk_tck


def list_pids(proc_root: Path = DEFAULT_PROC_ROOT) -> list[int]:
    """Return numeric PID directory names under ``proc_root`` (caller handles ``OSError``)."""
    return [int(name) for name in os.listdir(proc_root) if name.isascii() and name.isdigit()]
