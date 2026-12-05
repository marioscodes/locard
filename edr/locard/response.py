"""Freeze responder: pause a misbehaving AI agent's processes with SIGSTOP (T39a, E106, E113).

What it stops, and why the target is the nearest process with its own AI signal:
    On a near-certain trigger (``canary_touch`` or ``taint_flow``), ``Freezer.target`` walks up
    from the triggering process to the nearest process (itself or an ancestor) that exhibited
    its own AI enrollment signal (a ``Signal.key`` in ``enroll.signals(root)``, e.g.
    ``node:claude``). It stops that target first so it cannot fork further, then stops its live
    descendants from ``ProcessTree``, then re-scans ``/proc`` up to ``max_passes`` times to
    catch children forked before ``SIGSTOP`` landed. It never stops anything above that target:
    enrollment merges child trees into an enrolled ancestor, so the top root can be an IDE
    with an AI plugin whose integrated terminal launched the agent. It also never signals PID 1,
    the sensor's own PID or its ancestors, or protected identities in ``config/response.toml``
    (init/systemd, sshd, display servers, terminal emulators, tmux/screen servers).

Why SIGSTOP (not cgroup freeze, not kill):
    * Not ``cgroup.freeze``: agents launched in a user desktop or SSH session share the user's
      session cgroup, so freezing the cgroup would freeze the desktop or session.
    * Not ``SIGKILL``: killing is irreversible on a false positive, whereas ``SIGSTOP`` pauses
      the processes so an operator can inspect or resume them with ``SIGCONT``.
    * Same-UID compatible: when the sensor and agent share a UID, ``os.kill(..., SIGSTOP)``
      needs no extra kernel capabilities (kill(2); unverified in our Compose setup, E106).

PID-reuse check with tolerance (E3, E113):
    Linux reuses PIDs, so before every ``SIGSTOP`` and every ``SIGCONT`` the responder reads
    ``/proc/<pid>/stat`` after the last ``')'`` (fields 4 ``ppid`` and 22 ``starttime``) and
    converts clock ticks to nanoseconds since boot for /proc-mode keys and adds ``btime``
    from ``/proc/stat`` for Tracee keys (nanoseconds since 1970 UTC). Because ``btime`` has 1-second
    resolution while Tracee timestamps have nanosecond resolution, start times are accepted as
    the same process within ``start_match_tolerance_ms`` (default 1000 ms, E113). A larger gap
    means the PID was reused and is never signalled.

State file and crash recovery (E106 (e)):
    Every stopped ``(pid, start_time)`` pair is persisted atomically to
    ``<state_dir>/frozen.json``. If the sensor is killed or crashes, ``thaw_all()`` (invoked
    by ``locard thaw``) reads ``frozen.json``, re-verifies each PID's start time before
    sending ``SIGCONT``, and clears the state file.

Honest limit (E106):
    Tracee reports events after the kernel syscall completes, so freezing **contains** the
    agent (stops whatever it tries next) rather than preventing the very first read or send;
    blocking the first operation inline needs ``fanotify`` permission events or BPF-LSM
    (roadmap). The re-scan can check the ``protect`` identity list when the process has a
    matching node in ``ProcessTree``. A child reparented before the re-scan can escape.
"""

from __future__ import annotations

import functools
import json
import logging
import os
import signal
import tomllib
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from locard.config import config_path
from locard.enroll import Enrollment
from locard.events import ProcKey
from locard.tree import ProcessTree

log = logging.getLogger(__name__)

# SI definitions (exact): nanoseconds per second and per millisecond.
NS_PER_SECOND = 1_000_000_000
NS_PER_MS = 1_000_000

# proc_pid_stat(5): field 2 is `(comm)` which may contain spaces or ')'. After the last ')',
# tokens start at field 3 (`state`, index 0), so field 4 (`ppid`) is index 1 and field 22
# (`starttime` in clock ticks since boot) is index 19. Verified on /proc/self/stat.
_STAT_PPID_IDX = 1
_STAT_STARTTIME_IDX = 19
_STAT_MIN_FIELDS_AFTER_COMM = 20

_DEFAULT_PROC_ROOT = Path("/proc")
_CONFIG_FIELDS = frozenset({"freeze", "protect", "max_passes", "start_match_tolerance_ms"})

SendSignal = Callable[[int, int], None]
# Injected readers may supply a single start time in the E113 two-field shape.
ProcStat = tuple[int, int] | tuple[int, int, int]
ReadStat = Callable[[int], ProcStat | None]
ListPids = Callable[[], Sequence[int]]


@dataclass(frozen=True)
class ResponseConfig:
    """Configuration for ``Freezer`` loaded from ``config/response.toml``."""

    freeze: bool
    protect: frozenset[str]
    max_passes: int
    start_match_tolerance_ms: int = 1000


@dataclass(frozen=True)
class FreezeResult:
    """Outcome of one ``Freezer.freeze`` call (T39a)."""

    target: ProcKey | None
    stopped: tuple[ProcKey, ...]
    blocked: bool  # True for blocked and blocked_partial.
    outcome: str


def _read_table(data: dict, cfg_path: Path, name: str) -> dict:
    entry = data.get(name)
    if not isinstance(entry, dict):
        raise ValueError(f"{cfg_path}: missing [{name}] table")
    source = entry.get("source")
    if not isinstance(source, str) or not source.strip():
        raise ValueError(f"{cfg_path}: [{name}] is missing a non-empty 'source' (E23 R4)")
    if "value" not in entry:
        raise ValueError(f"{cfg_path}: [{name}] is missing 'value'")
    return entry


def load_response_config(path: Path | None = None) -> ResponseConfig:
    """Load ``ResponseConfig`` from ``response.toml`` (default: config directory)."""
    cfg_path = Path(path) if path is not None else config_path("response.toml")
    data = tomllib.loads(cfg_path.read_text(encoding="utf-8"))

    unknown = set(data) - _CONFIG_FIELDS
    if unknown:
        raise ValueError(f"{cfg_path}: unknown sections {sorted(unknown)}")

    freeze_val = _read_table(data, cfg_path, "freeze")["value"]
    if not isinstance(freeze_val, bool):
        raise ValueError(f"{cfg_path}: [freeze].value must be a bool, got {freeze_val!r}")

    protect_entry = data.get("protect")
    if isinstance(protect_entry, dict):
        protect_raw = _read_table(data, cfg_path, "protect")["value"]
        if not isinstance(protect_raw, list) or not all(
            isinstance(item, str) and item.strip() for item in protect_raw
        ):
            raise ValueError(f"{cfg_path}: [protect].value must be a list of non-empty strings")
        protect = frozenset(protect_raw)
    else:
        raise ValueError(f"{cfg_path}: missing [protect] table")
    if not protect:
        raise ValueError(f"{cfg_path}: [protect].value must not be empty")

    max_passes = _read_table(data, cfg_path, "max_passes")["value"]
    if not isinstance(max_passes, int) or isinstance(max_passes, bool) or max_passes < 1:
        raise ValueError(f"{cfg_path}: [max_passes].value must be an int >= 1, got {max_passes!r}")

    tol_ms = _read_table(data, cfg_path, "start_match_tolerance_ms")["value"]
    if not isinstance(tol_ms, int) or isinstance(tol_ms, bool) or tol_ms < 0:
        raise ValueError(
            f"{cfg_path}: [start_match_tolerance_ms].value must be an int >= 0, got {tol_ms!r}"
        )

    return ResponseConfig(
        freeze=freeze_val,
        protect=protect,
        max_passes=max_passes,
        start_match_tolerance_ms=tol_ms,
    )


def _read_btime_ns(proc_root: Path) -> int | None:
    """Read system boot time (``btime`` in ``/proc/stat``, seconds since 1970 UTC) as ns.

    proc_stat(5): ``btime`` is integer seconds since the Unix epoch (1-second resolution,
    verified on this host). Returns None if unreadable or missing.
    """
    try:
        text = (proc_root / "stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("btime "):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return int(parts[1]) * NS_PER_SECOND
                except ValueError:
                    return None
    return None


@functools.cache
def _default_btime_ns() -> int | None:
    """Cache ``/proc/stat`` ``btime`` for the live ``/proc`` (boot time does not change)."""
    return _read_btime_ns(_DEFAULT_PROC_ROOT)


def read_stat(pid: int, *, proc_root: Path = _DEFAULT_PROC_ROOT) -> tuple[int, int, int] | None:
    """Read ``(ppid, start_epoch_ns, start_boot_ns)`` from ``/proc/<pid>/stat``.

    Parses after the last ``')'`` so process names containing spaces or ``')'`` cannot shift
    field positions, and converts ``starttime`` (field 22, clock ticks since boot via
    ``SC_CLK_TCK``) plus ``btime`` (``/proc/stat``) into nanoseconds since 1970 UTC to match
    ``ProcKey.start_ns`` (E113).
    """
    if pid <= 0:
        return None
    try:
        raw = (proc_root / str(pid) / "stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    rparen = raw.rfind(")")
    if rparen < 0:
        return None
    fields = raw[rparen + 1 :].split()
    if len(fields) < _STAT_MIN_FIELDS_AFTER_COMM:
        return None

    try:
        ppid = int(fields[_STAT_PPID_IDX])
        start_ticks = int(fields[_STAT_STARTTIME_IDX])
        clk_tck = int(os.sysconf("SC_CLK_TCK"))
    except (ValueError, OSError):
        return None
    if clk_tck <= 0:
        return None

    btime_ns = _default_btime_ns() if proc_root == _DEFAULT_PROC_ROOT else _read_btime_ns(proc_root)
    if btime_ns is None:
        return None

    start_epoch_ns = btime_ns + (start_ticks * NS_PER_SECOND) // clk_tck
    # Match procsource.py's _NS_PER_TICK conversion, which rounds before multiplying.
    start_boot_ns = start_ticks * (NS_PER_SECOND // clk_tck)
    return ppid, start_epoch_ns, start_boot_ns


def list_pids(*, proc_root: Path = _DEFAULT_PROC_ROOT) -> list[int]:
    """Return numeric PIDs currently visible in ``/proc``."""
    try:
        names = os.listdir(proc_root)
    except OSError:
        return []
    return [int(name) for name in names if name.isascii() and name.isdigit()]


class Freezer:
    """Contain an enrolled AI agent subtree by recording each key before sending SIGSTOP.

    PID reuse between the start-time check and kill(2) remains possible (A8-5).
    """

    def __init__(
        self,
        cfg: ResponseConfig,
        state_path: Path,
        *,
        send_signal: SendSignal = os.kill,
        read_stat: ReadStat = read_stat,
        list_pids: ListPids = list_pids,
        own_pid: int | None = None,
    ) -> None:
        self._cfg = cfg
        self._state_path = Path(state_path)
        self._send_signal = send_signal
        self._read_stat = read_stat
        self._list_pids = list_pids
        self._own_pid = os.getpid() if own_pid is None else own_pid
        self._tolerance_ns = cfg.start_match_tolerance_ms * NS_PER_MS

    def target(self, trigger: ProcKey, tree: ProcessTree, enroll: Enrollment) -> ProcKey | None:
        """Nearest ancestor (or ``trigger`` itself) with its own AI enrollment signal (E106 (d))."""
        node = tree.get(trigger)
        if node is None:
            return None
        root = enroll.root_of(trigger)
        if root is None:
            return None
        signal_keys = {sig.key for sig in enroll.signals(root)}
        for candidate in (node, *tree.ancestors(trigger)):
            if candidate.key in signal_keys:
                return candidate.key
        return None

    def freeze(self, trigger: ProcKey, tree: ProcessTree, enroll: Enrollment) -> FreezeResult:
        """Stop the target agent subtree with SIGSTOP and keep a ledger for thaw.

        A crash after writing the target key but before SIGSTOP leaves it marked
        as blocked. Later freezes of that target return early until thaw clears
        the key. Startup reconciliation is tracked in B34.
        """
        target_key = self.target(trigger, tree, enroll)
        if target_key is None:
            return FreezeResult(target=None, stopped=(), blocked=False, outcome="block_failed")

        if not self._cfg.freeze:
            # With freezing disabled, the event is logged without a freeze attempt.
            return FreezeResult(target=target_key, stopped=(), blocked=False, outcome="logged")

        existing = self._load_state()
        if existing is None:
            return FreezeResult(target=target_key, stopped=(), blocked=False, outcome="block_refused")
        if target_key in existing:
            return FreezeResult(target=target_key, stopped=(), blocked=True, outcome="blocked")

        protected_pids = self._protected_pids()
        if self._is_protected(target_key, tree, protected_pids):
            log.warning("response: refusing to freeze protected target %s", target_key)
            return FreezeResult(target=target_key, stopped=(), blocked=False, outcome="block_refused")

        # T39c: Tracee in the ebpf stack reports host PIDs; if `edr` is in another PID namespace the
        # target has no /proc entry here. Inferred from the T39b VM logs (consistent, not proven).
        # Only the target warns: descendants vanish normally when they exit.
        if self._read_stat(target_key.pid) is None:
            log.warning(
                "response: freeze target pid %d not visible in this PID namespace "
                "(ebpf stack: run with EDR_PID_MODE=host, see README); not frozen",
                target_key.pid,
            )
            return FreezeResult(target=target_key, stopped=(), blocked=False, outcome="block_failed")

        descendants = self._live_descendants_bfs(target_key, tree)
        planned = [*existing, target_key, *descendants]
        if not self._try_write_state(planned):
            return FreezeResult(target=target_key, stopped=(), blocked=False, outcome="block_failed")

        # E106 (d): stop the target first so it cannot fork while we stop descendants.
        if not self._try_stop(target_key):
            self._try_write_state(existing)
            return FreezeResult(target=target_key, stopped=(), blocked=False, outcome="block_failed")

        stopped: list[ProcKey] = [target_key]
        stopped_pids: set[int] = {target_key.pid}
        failed_keys: set[ProcKey] = set()

        for desc_key in descendants:
            if self._is_protected(desc_key, tree, protected_pids):
                # T74 / Astra #7: carry first-pass protection forward by PID.
                protected_pids.add(desc_key.pid)
                continue
            if self._try_stop(desc_key):
                stopped.append(desc_key)
                stopped_pids.add(desc_key.pid)
            else:
                failed_keys.add(desc_key)

        # Re-scan /proc to catch children forked between the tree snapshot and SIGSTOP.
        ledger_ok = True
        for _ in range(self._cfg.max_passes):
            candidates: dict[int, ProcStat] = {}
            for pid in self._list_pids():
                if pid <= 1 or pid in stopped_pids or pid in protected_pids:
                    continue
                stat = self._read_stat(pid)
                if stat is not None:
                    candidates[pid] = stat

            pass_stopped = False
            progress = True
            while progress and ledger_ok:
                progress = False
                for pid, stat in list(candidates.items()):
                    if stat[0] not in stopped_pids:
                        continue
                    del candidates[pid]
                    cand_key = ProcKey(pid, stat[1])
                    # T74 / Astra #7 / T68: check both start bases when supplied.
                    if cand_key in failed_keys or any(
                        self._is_protected(ProcKey(pid, start), tree, protected_pids)
                        for start in stat[1:]
                    ):
                        continue
                    ledger_ok = self._try_write_state([*planned, cand_key])
                    if not ledger_ok:
                        break
                    planned.append(cand_key)
                    if self._try_stop(cand_key):
                        stopped.append(cand_key)
                        stopped_pids.add(pid)
                        progress = True
                        pass_stopped = True
                    else:
                        failed_keys.add(cand_key)
            if not ledger_ok or not pass_stopped:
                break

        self._try_write_state([*existing, *stopped])
        log.info("response: froze target %s (%d process(es))", target_key, len(stopped))
        outcome = "blocked" if ledger_ok and not failed_keys else "blocked_partial"
        return FreezeResult(target=target_key, stopped=tuple(stopped), blocked=True, outcome=outcome)

    def thaw_all(self) -> list[ProcKey]:
        """Send SIGCONT to still-matching processes and keep failed entries.

        If the ledger cannot be read, leave it untouched.
        """
        entries = self._load_state()
        if not entries:
            return []

        protected_pids = self._protected_pids()
        thawed: list[ProcKey] = []
        remaining: list[ProcKey] = []
        for key in entries:
            if key.pid <= 1 or key.pid in protected_pids:
                continue
            stat = self._read_stat(key.pid)
            if stat is None:
                continue
            if not self._start_matches(key.start_ns, stat):
                log.info(
                    "response: pid %d start time mismatch on thaw (expected %d, got %s); skipping",
                    key.pid,
                    key.start_ns,
                    stat[1:],
                )
                continue
            if self._send(key.pid, signal.SIGCONT):
                thawed.append(key)
            else:
                remaining.append(key)

        self._write_state(remaining)
        log.info("response: thawed %d process(es)", len(thawed))
        return thawed

    # --- internals ---------------------------------------------------------------------------

    def _start_matches(self, expected_start: int, stat: ProcStat) -> bool:
        # Range reasoning (not measured): for uptimes under ~3 years, since-boot values
        # are < 1e17 ns and contemporary epoch values are > 1e18 ns. That gap keeps
        # the bases distinct at the existing tolerance.
        return any(abs(actual - expected_start) <= self._tolerance_ns for actual in stat[1:])

    def _protected_pids(self) -> set[int]:
        """PID 1, the sensor's own PID, and all of the sensor's ancestors from ``read_stat``."""
        protected = {1, self._own_pid}
        pid = self._own_pid
        seen: set[int] = set()
        while pid > 1 and pid not in seen:
            seen.add(pid)
            stat = self._read_stat(pid)
            if stat is None:
                break
            ppid = stat[0]
            if ppid <= 0:
                break
            protected.add(ppid)
            pid = ppid
        return protected

    def _is_protected(self, key: ProcKey, tree: ProcessTree, protected_pids: set[int]) -> bool:
        if key.pid <= 1 or key.pid in protected_pids:
            return True
        node = tree.get(key)
        return node is not None and node.identity in self._cfg.protect

    def _live_descendants_bfs(self, root_key: ProcKey, tree: ProcessTree) -> list[ProcKey]:
        """Live descendants of ``root_key`` from ``tree`` in parent-before-child BFS order."""
        root_node = tree.get(root_key)
        if root_node is None:
            return []
        result: list[ProcKey] = []
        queue: deque[ProcKey] = deque(root_node.children)
        seen: set[ProcKey] = {root_key}
        while queue:
            key = queue.popleft()
            if key in seen:
                continue
            seen.add(key)
            node = tree.get(key)
            if node is None:
                continue
            if node.exited_ns is None:
                result.append(key)
            queue.extend(node.children)
        return result

    def _try_stop(self, key: ProcKey) -> bool:
        stat = self._read_stat(key.pid)
        if stat is None:
            return False
        if not self._start_matches(key.start_ns, stat):
            log.info(
                "response: pid %d start time mismatch (expected %d, got %s); skipping SIGSTOP",
                key.pid,
                key.start_ns,
                stat[1:],
            )
            return False
        return self._send(key.pid, signal.SIGSTOP)

    def _send(self, pid: int, sig: int) -> bool:
        try:
            self._send_signal(pid, sig)
        except OSError as exc:
            log.warning("response: failed to send signal %d to pid %d: %s", sig, pid, exc)
            return False
        return True

    def _load_state(self) -> list[ProcKey] | None:
        """Return an empty list for a missing ledger and None for an unreadable one."""
        try:
            raw = json.loads(self._state_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, NotADirectoryError):
            # A file in the parent path also means there is no ledger to read.
            return []
        except (OSError, ValueError, RecursionError) as exc:
            log.warning("response: failed to read %s: %s", self._state_path, exc)
            return None
        if not isinstance(raw, list):
            log.warning("response: expected JSON list in %s, got %s", self._state_path, type(raw).__name__)
            return None

        seen: set[ProcKey] = set()
        entries: list[ProcKey] = []
        for item in raw:
            if (
                isinstance(item, list)
                and len(item) == 2
                and isinstance(item[0], int)
                and not isinstance(item[0], bool)
                and isinstance(item[1], int)
                and not isinstance(item[1], bool)
            ):
                key = ProcKey(item[0], item[1])
                if key not in seen:
                    seen.add(key)
                    entries.append(key)
        return entries

    def _try_write_state(self, entries: Sequence[ProcKey]) -> bool:
        try:
            self._write_state(list(dict.fromkeys(entries)))
        except OSError as exc:
            log.warning("response: failed to write %s: %s", self._state_path, exc)
            return False
        return True

    def _write_state(self, entries: Sequence[ProcKey]) -> None:
        """Write ``frozen.json`` atomically via a temp file + fsync + os.replace."""
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._state_path.with_name(f".{self._state_path.name}.{os.getpid()}.tmp")
        payload = json.dumps([[k.pid, k.start_ns] for k in entries]).encode("utf-8")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self._state_path)
