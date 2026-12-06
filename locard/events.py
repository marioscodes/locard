"""The internal event type: what reader.py produces and tree.py and the detectors consume.

One class per Tracee event we record (edr/tracee/policy.yaml). Every class shares the header
fields of `Event`. Field names are ours, not Tracee's, so the rest of the code doesn't depend on
Tracee's JSON. All times are integer nanoseconds since 1970 (UTC), the unit Tracee uses.

Facts checked on the `smoke` recording (Tracee 0.24.1, kernel 6.8.0-149), which the process tree
has to handle:

- Lines are NOT strictly in time order (11 of 1160 out of order, by up to ~4 ms). Sort before use;
  `reader.replay()` does.
- `Fork` is also emitted for new THREADS (41 of 103): then `child_tid != child_pid` and the
  "child" is a thread of an existing process, not a new process. See `Fork.is_thread`.
- `Exit` is also emitted when one thread exits (25 of 97). The process is gone only when
  `process_exit` is True.
- `thread_start_ns` is the start time of the THREAD that caused the event. It equals the
  process start time only when `tid == pid`. Same for `Fork.parent_start_ns`.
- For a new process, `(Fork.child_pid, Fork.child_start_ns)` equals `(pid, thread_start_ns)` of
  that process's later events from its main thread (62 of 62 matched).
- `entity_id` (Tracee's processEntityId) was the same for every event of one process, across
  threads and across exec, and never shared between two PIDs. The child's `parent_entity_id`
  equalled the fork event's `entity_id` 62 of 62 times. How Tracee computes it (a hash of PID
  and start time, I believe) is NOT verified, so a fork event can't tell you the child's
  entity_id in advance.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import NamedTuple


class ProcKey(NamedTuple):
    """A process identity that survives PID reuse: (PID, process start time in ns)."""

    pid: int
    start_ns: int


@dataclass(frozen=True, slots=True)
class Event:
    """Fields every event has. Not used on its own; see the subclasses."""

    ts_ns: int  # when the event happened
    pid: int  # process ID (thread group ID), as seen from the host
    tid: int  # thread ID that caused the event
    ppid: int  # parent PID *at the time of the event* (changes if the parent dies)
    uid: int | None  # None when unknown (e.g. unreadable /proc/<pid>/status, E115)
    comm: str  # process name, max 15 chars, changes on exec
    thread_start_ns: int  # start time of thread `tid` (= process start only if tid == pid)
    entity_id: int  # Tracee's processEntityId: stable per process (see module docstring)
    parent_entity_id: int  # Tracee's parentEntityId, at the time of the event
    container_id: str  # "" when not in a container


@dataclass(frozen=True, slots=True)
class Fork(Event):
    """A new process or a new thread. The header fields describe the PARENT (the caller)."""

    parent_pid: int
    parent_tid: int
    parent_start_ns: int  # start time of the parent THREAD that called fork/clone
    child_pid: int
    child_tid: int
    child_start_ns: int

    @property
    def is_thread(self) -> bool:
        """True when this created a thread inside an existing process, not a new process."""
        return self.child_tid != self.child_pid

    @property
    def child(self) -> ProcKey:
        return ProcKey(self.child_pid, self.child_start_ns)


@dataclass(frozen=True, slots=True)
class Exec(Event):
    """A process replaced its program (execve). PID and start time stay the same."""

    pathname: str  # the program file, e.g. /usr/bin/python3.12
    argv: tuple[str, ...]
    interpreter: str  # the ELF loader (ld-linux...), or "". NOT a #! script interpreter.
    # Not yet checked: what pathname/argv look like when a #! script is executed directly.
    cwd: str
    dev: int  # dev + inode + ctime identify the file even if renamed
    inode: int
    ctime: int
    sha256: str  # "" if Tracee didn't compute it


@dataclass(frozen=True, slots=True)
class Exit(Event):
    """A thread exited. The whole process is gone only if `process_exit` is True."""

    exit_code: int
    signal: int
    process_exit: bool


@dataclass(frozen=True, slots=True)
class FileOpen(Event):
    pathname: str
    flags: str  # e.g. "O_RDONLY|O_CLOEXEC"
    dev: int
    inode: int

    @property
    def writes(self) -> bool:
        return "O_WRONLY" in self.flags or "O_RDWR" in self.flags


@dataclass(frozen=True, slots=True)
class Connect(Event):
    """connect() on a socket. Exactly one of (addr, port) or unix_path is filled in."""

    family: str  # "AF_INET", "AF_INET6", "AF_UNIX", or whatever else Tracee reports
    addr: str  # IP address, "" for AF_UNIX
    port: int  # 0 for AF_UNIX
    unix_path: str  # "" unless AF_UNIX


class DnsAnswer(NamedTuple):
    name: str  # the name this record answers for
    type: str  # "A", "AAAA", "CNAME", ...
    value: str  # the IP for A/AAAA, the target for CNAME, "" otherwise


@dataclass(frozen=True, slots=True)
class Dns(Event):
    """A DNS packet seen by the process that sent or received it."""

    is_response: bool  # False = question going out, True = answer coming back
    questions: tuple[str, ...]  # names asked about
    answers: tuple[DnsAnswer, ...]  # empty for questions


@dataclass(frozen=True, slots=True)
class EnvKey(Event):
    """Environment variable NAMES seen in /proc/<pid>/environ (E103).

    Carries variable names only and has no value field, so secret values can
    never enter the pipeline. Emitted only by the /proc polling source.
    """

    names: tuple[str, ...]


AnyEvent = Fork | Exec | Exit | FileOpen | Connect | Dns | EnvKey
