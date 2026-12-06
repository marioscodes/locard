"""Event sources: where the pipeline's events come from, all with one shape.

A *source* is an iterator of ``events.py`` objects, with ``None`` meaning "nothing arrived for
``poll_s`` seconds" (an idle tick, so the main loop can still send heartbeats and flush). The
pipeline doesn't care where events come from, which matters because E79 defines fallback levels
when eBPF is not available:

1. Tracee's live JSON stream -> ``tracee_source`` (this module).
2. strace on agent-sim and 3. ``/proc`` polling -> later sources (T30), same shape.
4. A labelled recording -> ``replay_source`` (also what the tests use).

Two small filters sit between a source and the pipeline:

- ``reorder``: Tracee writes lines in per-CPU order, not quite sorted by time, but the process
  tree assumes sorted input (E7, E13). Recordings are sorted in memory by ``reader.replay``; a
  live stream can't be, so we hold each event for ``hold_ns`` and emit in time order.
  The 100 ms default: Fable measured out-of-order lines up to 34.8 ms on 995,573 events in file
  order (E7's "~4 ms" came from the small ``smoke`` recording only), so 100 ms is about a 3x
  margin. Unverified under heavy load, where per-CPU buffers may drain later.
- ``drop_pids``: drops events from the sensor's own process and Tracee's, so we don't watch
  ourselves.

Why built this way: plain generators, one job each, chained like
``drop_pids(reorder(tracee_source(...)), ...)``. Parsing is not done here: every line goes
through ``reader.parse_lines`` / ``reader.parse_event`` and recordings through
``reader.replay``, so there is exactly one Tracee parser. Waiting and sleeping are passed in
(``wait``, ``sleep``) so tests never touch the real clock.
"""

from __future__ import annotations

import dataclasses
import heapq
import logging
import os
import select
import stat
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from .events import AnyEvent, Fork
from .reader import ReadStats, parse_lines, replay
from .report import NS_PER_SECOND as NS_PER_S

log = logging.getLogger(__name__)

Source = Iterator[AnyEvent | None]  # None = nothing arrived for poll_s (an idle tick)

# E82: each looped replay pass (and each further file when rebasing) starts 1 s after the
# previous one's last event, so its process keys are new and time keeps increasing.
PASS_GAP_NS = 1 * NS_PER_S

# Bytes asked for per read. Any size works: partial lines are kept until their newline.
_READ_SIZE = 65536


@dataclass
class SourceStats:
    """Counters shared by a source and its filters. The runner reports them as health."""

    lines: int = 0  # E82: every non-empty line read, bad and unknown event types included
    bad_lines: int = 0  # lines that were not a valid Tracee event (skipped)
    late: int = 0  # events older than one reorder had already emitted (emitted anyway)
    forced: int = 0  # E83: events emitted early because reorder reached max_held
    dropped_own: int = 0  # events from our own pids, dropped by drop_pids
    proc_errors: int = 0  # E102: unreadable /proc entries skipped by proc_source


def _proc_readable(proc_root: Path) -> bool:
    """True when ``proc_root`` exists and its entries can be listed."""
    if not proc_root.is_dir():
        return False
    try:
        os.listdir(proc_root)
        return True
    except OSError:
        return False


def _read_pid1_comm(proc_root: Path) -> str | None:
    """Read PID 1's comm from ``proc_root/1/comm`` (or ``stat`` fallback), else None."""
    try:
        return (proc_root / "1" / "comm").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        pass
    try:
        raw = (proc_root / "1" / "stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    lparen, rparen = raw.find("("), raw.rfind(")")
    if lparen >= 0 and rparen > lparen:
        return raw[lparen + 1 : rparen]
    return None


def pick_source(
    *,
    tracee_path: Path | None,
    proc_root: Path = Path("/proc"),
    replay_paths: Sequence[Path] = (),
    proc_pid1_comm: str | None = None,
    wait_s: float = 0.0,  # T62 card: waiting is opt-in.
    max_age_s: float | None = None,  # T62 card: age filtering is opt-in.
    now: Callable[[], float] = time.time,  # T62 card: compare mtime against wall-clock time.
    sleep: Callable[[float], None] = time.sleep,
) -> str:
    """Choose the best available event source (E79, E88, E102, E111, E114): tracee -> proc -> replay.

    Why: ``--source auto`` lets the same image run with eBPF when ``tracee`` is present,
    fall back to ``/proc`` polling inside ``agent-sim``'s shared PID namespace without extra
    capabilities, or fall back to a labelled replay. Requiring ``proc_pid1_comm`` to match
    ``/proc/1/comm`` ensures ``auto`` never polls a whole host ``/proc`` (host poller is on
    the roadmap, E79) and avoids reading developer processes' environment variable names.
    """
    tracee_reason = "no tracee input path configured"
    if tracee_path is not None:
        deadline = now() + wait_s
        while True:
            try:
                info = tracee_path.stat()
            except (FileNotFoundError, NotADirectoryError):
                info = None

            reason = f"{tracee_path} missing"
            if info is not None and not stat.S_ISDIR(info.st_mode):
                # T62 card: age is wall-clock time minus the file's modification time.
                if max_age_s is None or now() - info.st_mtime <= max_age_s:
                    log.info("source: picked tracee (%s)", tracee_path)
                    return "tracee"
                reason = f"{tracee_path} stale"
                if reason != tracee_reason:
                    log.info("source: %s", reason)
            tracee_reason = reason

            remaining = deadline - now()
            if wait_s > 0 and remaining > 0:
                sleep(min(1.0, remaining))  # T62 card: poll every second, within the wait budget.
            else:
                break

    if not proc_pid1_comm:
        proc_reason = "proc_pid1_comm not set"
    elif not _proc_readable(proc_root):
        proc_reason = f"{proc_root} not readable"
    else:
        pid1_comm = _read_pid1_comm(proc_root)
        if pid1_comm == proc_pid1_comm:
            log.info(
                "source: picked proc (%s; PID 1 comm %r matches; %s)",
                proc_root,
                pid1_comm,
                tracee_reason,
            )
            return "proc"
        if pid1_comm is None:
            proc_reason = f"PID 1 comm unreadable (expected {proc_pid1_comm!r})"
        else:
            proc_reason = f"PID 1 comm is {pid1_comm!r}, expected {proc_pid1_comm!r}"

    if any(p.is_file() for p in replay_paths):
        log.info("source: picked replay (%s; /proc skipped: %s)", tracee_reason, proc_reason)
        return "replay"

    raise FileNotFoundError(
        f"no available event source ({tracee_reason}; /proc skipped: {proc_reason}; no replay file)"
    )


def _is_regular_file(stream: IO[bytes]) -> bool:
    """True for regular files (and non-fd streams), False for pipes/FIFOs/sockets."""
    try:
        fd = stream.fileno()
    except (AttributeError, OSError):
        return True
    return stat.S_ISREG(os.fstat(fd).st_mode)


def _select_wait(stream: IO[bytes], timeout: float) -> bool:
    """Default ``wait``: True if ``stream`` has data (or EOF) within ``timeout`` seconds.

    E82: ``select`` reports a regular file as always ready, even at end of file, so following a
    growing file would spin at 100% CPU. For a regular file we sleep ``timeout`` and return False
    so the caller yields an idle tick and reads again.
    """
    if _is_regular_file(stream):
        time.sleep(timeout)
        return False
    ready, _, _ = select.select([stream], [], [], timeout)
    return bool(ready)


def _parse_line(line: bytes, rs: ReadStats, stats: SourceStats) -> Iterator[AnyEvent]:
    """One complete line -> 0 or 1 events, counting it in ``stats``. Parsing is reader's."""
    if not line.strip():
        return
    stats.lines += 1
    before = rs.bad_lines
    # errors="replace": a stray non-UTF-8 byte in a path shouldn't cost us the whole event.
    yield from parse_lines([line.decode("utf-8", errors="replace")], rs)
    stats.bad_lines += rs.bad_lines - before


def _pipe_chunks(
    stream: IO[bytes], poll_s: float, wait: Callable[[IO[bytes], float], bool]
) -> Iterator[bytes | None]:
    """Read from a pipe or FIFO: wait for readiness before every read and stop at EOF (E83)."""
    # read1 returns what is available instead of blocking until the buffer is full, and leaves
    # nothing in Python's buffer, so select() on the file descriptor stays truthful.
    read = getattr(stream, "read1", stream.read)
    while True:
        if not wait(stream, poll_s):
            yield None
            continue
        chunk = read(_READ_SIZE)
        if not chunk:
            return
        yield chunk


def _file_chunks(
    stream: IO[bytes], follow: bool, poll_s: float, wait: Callable[[IO[bytes], float], bool]
) -> Iterator[bytes | None]:
    """Read a regular file to EOF; only with ``follow=True`` poll at EOF and keep reading (E83)."""
    read = getattr(stream, "read1", stream.read)
    while True:
        chunk = read(_READ_SIZE)
        if chunk:
            yield chunk
            continue
        if not follow:
            return
        if not wait(stream, poll_s):
            yield None


def tracee_source(
    stream: IO[bytes],
    *,
    follow: bool,
    poll_s: float = 1.0,
    stats: SourceStats,
    wait: Callable[[IO[bytes], float], bool] = _select_wait,
) -> Source:
    """Events from Tracee's JSON output, one line at a time.

    E83: pipes/FIFOs and regular files are handled separately:
    - Pipe or FIFO: wait up to ``poll_s`` for readiness before every read, yield ``None`` on
      timeout, and stop at EOF (even when ``follow=True``).
    - Regular file: read until EOF; with ``follow=False`` stop there, with ``follow=True`` sleep
      ``poll_s`` (via ``wait``), yield ``None``, and read again.

    A line written in pieces is kept until its newline arrives. Bad lines are counted and
    skipped, never raised. Unknown event types are counted in ``lines`` only.
    """
    chunks = (
        _file_chunks(stream, follow, poll_s, wait)
        if _is_regular_file(stream)
        else _pipe_chunks(stream, poll_s, wait)
    )
    rs = ReadStats()
    pending = b""  # the start of a line whose newline hasn't arrived yet
    for chunk in chunks:
        if chunk is None:
            yield None
            continue
        *lines, pending = (pending + chunk).split(b"\n")
        for line in lines:
            yield from _parse_line(line, rs, stats)
    # The stream ended without a final newline: parse what is left (counted bad if broken).
    yield from _parse_line(pending, rs, stats)


def _shift(ev: AnyEvent, offset: int) -> AnyEvent:
    """``ev`` with every event time and process start time moved by ``offset`` ns.

    Checked against each dataclass in events.py:
    - Event (all types): ``ts_ns`` and ``thread_start_ns`` -> shifted.
    - Fork: ``parent_start_ns`` and ``child_start_ns`` -> shifted, so a Fork's child key still
      equals the child's later (pid, thread_start_ns).
    - Exec: ``ctime`` is the program file's change time, not an event time -> NOT shifted (E82).
    - Exit, FileOpen, Connect, Dns: no other time fields.
    ``entity_id`` is an opaque number, not a time (events.py docstring), so it stays.
    """
    if offset == 0:
        return ev
    changes = {"ts_ns": ev.ts_ns + offset, "thread_start_ns": ev.thread_start_ns + offset}
    if isinstance(ev, Fork):
        changes["parent_start_ns"] = ev.parent_start_ns + offset
        changes["child_start_ns"] = ev.child_start_ns + offset
    return dataclasses.replace(ev, **changes)


def replay_source(
    paths: Sequence[Path],
    *,
    rebase_to_ns: int | None = None,
    speed: float | None = None,
    loop: bool = False,
    sleep: Callable[[float], None] = time.sleep,
) -> Source:
    """Events from recordings, each file sorted by time (``reader.replay``), files in order.

    ``rebase_to_ns``: the first event lands at this time; every time field moves by the same
    offset (see ``_shift``), so process keys stay consistent. Each further file, and each pass
    when ``loop=True``, starts ``PASS_GAP_NS`` after the last event before it, so keys are new
    and time only goes forward. Without rebase or loop, events keep their recorded times.

    ``speed=None``: as fast as possible. ``speed=1.0``: real time (2.0 = twice as fast), by
    calling ``sleep`` with the gap between consecutive events.
    """
    if speed is not None and speed <= 0:
        raise ValueError(f"speed must be > 0, got {speed}")
    chain = rebase_to_ns is not None or loop
    next_start = rebase_to_ns  # where the next file's first event should land (None = as is)
    prev_ts: int | None = None
    while True:
        emitted = False
        for path in paths:
            events = replay(path)
            if not events:
                continue
            offset = 0 if next_start is None else next_start - events[0].ts_ns
            for ev in events:
                out = _shift(ev, offset)
                if speed is not None and prev_ts is not None and out.ts_ns > prev_ts:
                    sleep((out.ts_ns - prev_ts) / NS_PER_S / speed)
                prev_ts = out.ts_ns
                emitted = True
                yield out
            if chain:
                next_start = events[-1].ts_ns + offset + PASS_GAP_NS
        if not loop or not emitted:  # an empty recording would loop forever doing nothing
            return


# E83: cap on buffered events if the event clock stalls without idle ticks. Unverified: ~4 min of
# the corpus's ~200 events/s peak, a few tens of MB.
DEFAULT_MAX_HELD = 50_000


def reorder(
    src: Source,
    *,
    hold_ns: int = 100_000_000,
    max_held: int = DEFAULT_MAX_HELD,
    stats: SourceStats,
) -> Source:
    """Emit events in time order, holding each until the newest time seen is ``hold_ns`` past it.

    An idle tick (``None``) flushes everything held, then passes the ``None`` on: nothing new
    arrived for a while, so nothing older is likely to come. At the end of ``src`` everything
    held is emitted. If more than ``max_held`` events accumulate (for example, a stalled event
    clock), the oldest event is emitted immediately and counted in ``stats.forced``. An event
    older than the last one emitted can't be put in order any more: it is emitted at once and
    counted in ``stats.late``.
    """
    if max_held < 1:
        raise ValueError(f"max_held must be >= 1, got {max_held}")
    held: list[tuple[int, int, AnyEvent]] = []  # heap of (ts_ns, arrival number, event)
    arrivals = 0  # tie-breaker: equal times keep arrival order, events are never compared
    newest: int | None = None
    last_emitted: int | None = None

    for ev in src:
        if ev is None:
            while held:
                last_emitted = held[0][0]
                yield heapq.heappop(held)[2]
            yield None
            continue
        if last_emitted is not None and ev.ts_ns < last_emitted:
            stats.late += 1
            yield ev
            continue
        heapq.heappush(held, (ev.ts_ns, arrivals, ev))
        arrivals += 1
        newest = ev.ts_ns if newest is None else max(newest, ev.ts_ns)
        while held and newest - held[0][0] >= hold_ns:
            last_emitted = held[0][0]
            yield heapq.heappop(held)[2]
        while len(held) > max_held:
            last_emitted = held[0][0]
            stats.forced += 1
            yield heapq.heappop(held)[2]

    while held:
        yield heapq.heappop(held)[2]


def drop_pids(src: Source, pids: Callable[[], set[int]], *, stats: SourceStats) -> Source:
    """Drop events whose ``pid`` is in ``pids()`` (our own process and Tracee's), counted.

    ``pids`` is a function, asked on every event, because Tracee's pid is known only after it
    starts and may change if it restarts.
    """
    for ev in src:
        if ev is not None and ev.pid in pids():
            stats.dropped_own += 1
            continue
        yield ev
