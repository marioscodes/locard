"""Short helpers to build events by hand in tests.

Only the fields a test cares about need to be given; the rest get harmless defaults.
Times are small integers in "ns" so tests stay readable: fork(10, ...) means at t=10.

    from tests.factories import fork, exec_, exit_
    events = [
        fork(t=10, parent=(100, 1), child=(200, 10)),
        exec_(t=11, proc=(200, 10), path="/usr/bin/python3", argv=["python3", "x.py"]),
        exit_(t=20, proc=(200, 10)),
    ]

`proc` / `parent` / `child` are (pid, start_ns) pairs, i.e. a ProcKey.
"""

from __future__ import annotations

from sentinel_edr.events import Connect, Dns, DnsAnswer, Exec, Exit, FileOpen, Fork


def _hdr(t: int, pid: int, start: int, tid: int | None = None, thread_start: int | None = None,
         ppid: int = 1, comm: str = "proc", uid: int = 1000) -> dict:
    return dict(
        ts_ns=t, pid=pid, tid=pid if tid is None else tid, ppid=ppid, uid=uid, comm=comm,
        thread_start_ns=start if thread_start is None else thread_start,
        entity_id=hash((pid, start)) & 0xFFFFFFFF, parent_entity_id=0, container_id="",
    )


def fork(t: int, parent: tuple[int, int], child: tuple[int, int], *, thread: bool = False,
         comm: str = "proc") -> Fork:
    """parent=(pid, start) forks child=(pid, start). thread=True: child is a new thread of parent."""
    ppid_, pstart = parent
    cpid, cstart = child
    return Fork(
        **_hdr(t, ppid_, pstart, comm=comm),
        parent_pid=ppid_, parent_tid=ppid_, parent_start_ns=pstart,
        child_pid=ppid_ if thread else cpid, child_tid=cpid, child_start_ns=cstart,
    )


def exec_(t: int, proc: tuple[int, int], path: str, argv: list[str] | None = None,
          comm: str | None = None) -> Exec:
    pid, start = proc
    return Exec(
        **_hdr(t, pid, start, comm=comm or path.rsplit("/", 1)[-1][:15]),
        pathname=path, argv=tuple(argv or [path]), interpreter="", cwd="/home/dev",
        dev=0, inode=0, ctime=0, sha256="",
    )


def exit_(t: int, proc: tuple[int, int], *, tid: int | None = None, process_exit: bool = True,
          code: int = 0) -> Exit:
    pid, start = proc
    return Exit(**_hdr(t, pid, start, tid=tid), exit_code=code, signal=0, process_exit=process_exit)


def open_(t: int, proc: tuple[int, int], path: str, flags: str = "O_RDONLY") -> FileOpen:
    pid, start = proc
    return FileOpen(**_hdr(t, pid, start), pathname=path, flags=flags, dev=0, inode=0)


def connect(t: int, proc: tuple[int, int], addr: str, port: int = 443) -> Connect:
    pid, start = proc
    fam = "AF_INET6" if ":" in addr else "AF_INET"
    return Connect(**_hdr(t, pid, start), family=fam, addr=addr, port=port, unix_path="")


def dns_answer(t: int, proc: tuple[int, int], name: str, *ips: str) -> Dns:
    pid, start = proc
    answers = tuple(DnsAnswer(name, "AAAA" if ":" in ip else "A", ip) for ip in ips)
    return Dns(**_hdr(t, pid, start), is_response=True, questions=(name,), answers=answers)
