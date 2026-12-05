"""Taint-lite: detect when an enrolled AI tree reads a sensitive file and talks to an AI domain (T18, E50).

The rule in plain words (E50):
    An enrolled process tree that reads a sensitive file and holds or makes a connection to an
    AI domain is a ``Flow``, whichever comes first and whichever processes in the tree do each.

Why it is built this way:

* **Tree-wide and order-free (E50).** Recordings of real agents (``agy-manual-*-1``,
  ``claude-probe-*-1``; E47, E49) showed two patterns that break simple "process reads, then
  that same process connects" taint:
  1. Both agents open persistent HTTPS connections at startup and reuse them across tool calls,
     never opening a new connection after reading a file (so "connect first, read later" is the
     common real-agent case, and a read can happen long after the last connect).
  2. Claude Code reads files through child processes (``cat``, ``wc``, ``head``, ``python3``)
     while the parent holds the AI connection; an MCP server is also a child in the same tree.
  Matching across the whole enrolled tree covers both without pipe or IPC tracking.
* **Why "holds a connection" means "connected and not exited".** Tracee has no socket-close
  event in ``edr/tracee/policy.yaml``. Because real agents keep one HTTP/2 connection open for
  the whole session, a process in the tree that connected to an AI domain and has not yet had
  a whole-process exit (``Exit.process_exit=True``, E6) is treated as still holding that
  connection.
* **Read first, connect later (E67).** If the sensitive read comes before any live AI
  connection (such as ``agent-sim``'s ``per_request`` mode, E48), a connection to an AI domain
  in the same tree within ``read_first_window_ns`` (configured 120 s, unverified) completes the
  ``Flow`` at the connection's timestamp.
* **Late enrollment (E63).** A sensitive read is remembered for ``read_first_window_ns`` even
  if the tree is not enrolled yet when the read happens, so a tree that enrolls shortly after
  (for example on that AI connection itself) still produces a ``Flow``.
* **Every AI domain counts as a destination (E66, E92).** ``ai_destination_for`` is expected
  to be ``AiSignalRules.ai_destination_for`` (every domain in ``ai_domains.toml``, including
  shared Google domains with ``enroll = false``, E61), returning the canonical domain name;
  the enrollment gate already keeps benign processes on shared IPs out.
* **Privacy (E34, E59).** Only the rule label (from ``config/sensitive.toml``) and safe process
  identities leave this module in ``Flow``, never the file path. All tuned lists and constants
  live in ``config/sensitive.toml`` with sources (E23 R4).
"""

from __future__ import annotations

import logging
import posixpath
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from locard.config import config_path
from locard.events import AnyEvent, Connect, Exit, FileOpen, ProcKey
from locard.netmap import NetMap
from locard.tree import Node, ProcessTree

log = logging.getLogger(__name__)

NS_PER_SECOND = 1_000_000_000

# Process chain limit in edr/schema/event.schema.json (E19).
MAX_CHAIN_LENGTH = 16

# E59: longest allowed sensitive label, matching canary.py (chosen limit, unverified).
MAX_LABEL_CHARS = 40

# E58: home directories under Linux FHS (/home/<user> and /root). Sure for the dev VM;
# reading custom homes from /etc/passwd is BACKLOG B16 (unverified elsewhere).
_HOME_PARENT = "/home/"
_ROOT_HOME = "/root/"


@dataclass(frozen=True)
class SensitiveRule:
    """One labelled category of sensitive files from ``config/sensitive.toml``."""

    label: str
    patterns: tuple[str, ...]
    excludes: tuple[str, ...] = ()
    _matchers: tuple[tuple[bool, re.Pattern[str]], ...] = field(default=(), repr=False, compare=False)
    _excluders: tuple[tuple[bool, re.Pattern[str]], ...] = field(default=(), repr=False, compare=False)

    def matches(self, norm_path: str, home_path: str | None) -> bool:
        """True if ``norm_path`` (or its ``~/...`` form) matches a pattern and no exclude."""
        if not any(_test_compiled(is_home, rx, norm_path, home_path) for is_home, rx in self._matchers):
            return False
        return not any(_test_compiled(is_home, rx, norm_path, home_path) for is_home, rx in self._excluders)


@dataclass(frozen=True)
class SensitiveRules:
    """The parsed ``config/sensitive.toml``."""

    labels: dict[str, SensitiveRule]
    bits: float = 8.0  # E69: configured 8 bits (unverified)
    read_first_window_s: int = 120  # E67: configured 120 s (unverified)
    dedupe_s: int = 600  # T18 card: 10-minute dedupe like T10 (unverified)


@dataclass(frozen=True)
class Flow:
    """One sensitive-file-to-AI-destination flow inside an enrolled tree."""

    label: str  # sensitive file category label from sensitive.toml; never a path (E34)
    root: ProcKey  # enrolled root process of the tree
    reader: str  # identity of the process that read the sensitive file
    connector: str  # identity of the process that holds or made the AI connection
    domain: str  # AI domain name from netmap / ai_domains.toml
    chain: tuple[str, ...]  # tree.chain(reader_key), root first, at most 16 (E19)
    ts_ns: int  # timestamp when the flow completed (later of read / connect)
    # The process holding the AI connection: where the freeze starts (E106, T39b). Left out of
    # == so a flow is still compared by what is reported (labels and identities, not PIDs).
    connector_key: ProcKey | None = field(default=None, compare=False)


@dataclass(frozen=True)
class _LiveConn:
    """An AI connection opened by a process that has not yet exited."""

    domain: str
    ts_ns: int


@dataclass(frozen=True)
class _PendingRead:
    """A sensitive read kept for ``read_first_window_ns`` waiting for a connect or enrollment."""

    key: ProcKey
    identity: str
    chain: tuple[str, ...]
    label: str
    ts_ns: int


def _normalize(path: str) -> str:
    """Clean ``.``, ``..`` and doubled slashes without touching disk (like T10, E39)."""
    clean = posixpath.normpath(path)
    # On Linux a leading "//" is equivalent to "/"; posixpath keeps it per POSIX.
    if clean.startswith("//"):
        clean = "/" + clean.lstrip("/")
    return clean


def _as_home_path(path: str) -> str | None:
    """Turn ``/home/<user>/rest`` or ``/root/rest`` into ``~/rest``, else None (E58)."""
    if path.startswith(_HOME_PARENT):
        parts = path[len(_HOME_PARENT):].split("/", 1)
        if len(parts) == 2 and parts[0] and parts[1]:
            return "~/" + parts[1]
    elif path.startswith(_ROOT_HOME):
        rest = path[len(_ROOT_HOME):]
        if rest:
            return "~/" + rest
    return None


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a path glob (supporting ``**``, ``*``, ``?``) into a full-match regex.

    ``**/`` matches zero or more directory segments; trailing ``/**`` matches any path
    inside that directory; single ``*`` and ``?`` do not cross ``/``.
    """
    parts: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        if pattern.startswith("**/", i):
            # Allow empty prefix before "/" so leading "**/" matches root-level paths like "/.env".
            parts.append("(?:.*/)?")
            i += 3
        elif pattern[i:] == "**":
            parts.append(".+")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(parts), re.DOTALL)


def _compile_pattern(pattern: str) -> tuple[bool, re.Pattern[str]]:
    """Return ``(is_home_pattern, compiled_regex)`` for one glob pattern."""
    return pattern.startswith("~/"), _glob_to_regex(pattern)


def _test_compiled(is_home: bool, rx: re.Pattern[str], norm_path: str, home_path: str | None) -> bool:
    target = home_path if is_home else norm_path
    if target is None:
        return False
    return rx.fullmatch(target) is not None


def _validate_pattern(path: Path, label: str, raw: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{path}: {label!r} has an empty pattern {raw!r}")
    if raw.startswith("~/"):
        rest = _normalize(raw[2:])
        if rest == ".." or rest.startswith("../") or rest.startswith("/") or rest == ".":
            raise ValueError(f"{path}: pattern {raw!r} in {label!r} must stay inside '~/'")
        return "~/" + rest
    if raw.startswith(("/", "**/")):
        return raw
    raise ValueError(f"{path}: pattern {raw!r} in {label!r} must start with '~/', '/', or '**/'")


def load_sensitive_rules(path: str | Path | None = None) -> SensitiveRules:
    """Load sensitive file rules from ``sensitive.toml`` (default: config directory)."""
    cfg_path = Path(path) if path is not None else config_path("sensitive.toml")
    with open(cfg_path, "rb") as f:
        data = tomllib.load(f)

    raw_entries = data.get("sensitive", {})
    if not isinstance(raw_entries, dict) or not raw_entries:
        raise ValueError(f"{cfg_path}: missing non-empty [sensitive.*] table")

    labels: dict[str, SensitiveRule] = {}
    for label, entry in raw_entries.items():
        if not isinstance(label, str) or not label or "/" in label:
            raise ValueError(f"{cfg_path}: label {label!r} must be non-empty and contain no '/'")
        if len(label) > MAX_LABEL_CHARS:
            raise ValueError(f"{cfg_path}: label {label!r} exceeds {MAX_LABEL_CHARS} characters (E59)")
        if not isinstance(entry, dict):
            raise ValueError(f"{cfg_path}: entry {label!r} must be a table")
        source = entry.get("source")
        if not isinstance(source, str) or not source.strip():
            raise ValueError(f"{cfg_path}: {label!r} is missing a non-empty 'source' (E23 R4)")

        raw_patterns = entry["paths"] if "paths" in entry else entry.get("patterns")
        if not isinstance(raw_patterns, list) or not raw_patterns:
            raise ValueError(f"{cfg_path}: {label!r} must define a non-empty 'paths' list")
        patterns = tuple(_validate_pattern(cfg_path, label, p) for p in raw_patterns)

        raw_excludes = entry.get("exclude", [])
        if not isinstance(raw_excludes, list):
            raise ValueError(f"{cfg_path}: {label!r} 'exclude' must be a list")
        excludes = tuple(_validate_pattern(cfg_path, label, p) for p in raw_excludes)

        labels[label] = SensitiveRule(
            label=label,
            patterns=patterns,
            excludes=excludes,
            _matchers=tuple(_compile_pattern(p) for p in patterns),
            _excluders=tuple(_compile_pattern(p) for p in excludes),
        )

    return SensitiveRules(
        labels=labels,
        bits=float(data.get("taint_bits", 8.0)),
        read_first_window_s=int(data.get("read_first_window_s", 120)),
        dedupe_s=int(data.get("dedupe_s", 600)),
    )


def _is_read_open(ev: FileOpen) -> bool:
    """True when ``FileOpen`` can read bytes (``O_RDONLY`` or ``O_RDWR``), not a directory open."""
    flags = ev.flags.split("|")
    # O_DIRECTORY opens a directory fd (e.g. ls / readdir), not a file's contents.
    if "O_DIRECTORY" in flags:
        return False
    return "O_RDONLY" in flags or "O_RDWR" in flags


class TaintWatch:
    """Watch process tree events and emit a ``Flow`` when sensitive reads meet AI connections."""

    def __init__(
        self,
        rules: SensitiveRules,
        tree: ProcessTree,
        netmap: NetMap,
        ai_destination_for: Callable[[str], str | None],
        root_of: Callable[[ProcKey], ProcKey | None],
        *,
        read_first_window_ns: int | None = None,
        dedupe_ns: int | None = None,
    ) -> None:
        self._rules = rules
        self._tree = tree
        self._netmap = netmap
        self._ai_destination_for = ai_destination_for
        self._root_of = root_of
        self._read_first_window_ns = (
            read_first_window_ns
            if read_first_window_ns is not None
            else rules.read_first_window_s * NS_PER_SECOND
        )
        self._dedupe_ns = (
            dedupe_ns
            if dedupe_ns is not None
            else rules.dedupe_s * NS_PER_SECOND
        )

        # Live AI connections per process, cleared when the whole process exits (E6).
        self._live_conns: dict[ProcKey, _LiveConn] = {}
        # Sensitive reads kept up to read_first_window_ns for read-first / late-enrollment flows.
        self._reads: list[_PendingRead] = []
        # E141: (enrolled root, label, destination domain) -> ts_ns of last emitted Flow, for
        # dedupe. The domain is in the key so a second destination (e.g. a policy domain, E133)
        # still gets its own flow after the first one fired.
        self._last_flow_ns: dict[tuple[ProcKey, str, str], int] = {}

    def observe(self, ev: AnyEvent, node: Node) -> list[Flow]:
        """Process one event after ``tree.apply(ev)`` and ``enroll.observe(ev, node)``.

        Returns every ``Flow`` the event completed, or an empty list. A list (not one
        ``Flow``) because a single AI connect can complete flows for several labels read
        earlier in the same tree (T18 fix round): one flow per label, none dropped.
        """
        if isinstance(ev, Exit):
            if ev.process_exit:
                self._live_conns.pop(node.key, None)
            return []

        if isinstance(ev, FileOpen):
            return self._observe_open(ev, node)

        if isinstance(ev, Connect):
            return self._observe_connect(ev, node)

        return []

    def forget(self, root: ProcKey) -> None:
        """Drop state for a pruned ``root``, or carry it over on an enrollment merge (E96)."""
        new_root = self._root_of(root)
        is_merge = new_root is not None and new_root != root

        for key, ts_ns in [(k, v) for k, v in self._last_flow_ns.items() if k[0] == root]:
            self._last_flow_ns.pop(key, None)
            if is_merge:
                moved = (new_root, key[1], key[2])
                prev = self._last_flow_ns.get(moved)
                if prev is None or ts_ns > prev:
                    self._last_flow_ns[moved] = ts_ns

        if not is_merge:
            for proc in [k for k in self._live_conns if self._root_of(k) == root]:
                self._live_conns.pop(proc, None)
            self._reads = [r for r in self._reads if self._root_of(r.key) != root]

    def read_label(self, ev: FileOpen) -> str | None:
        """Match a sensitive read using the file rules, without updating taint state."""
        if not _is_read_open(ev):
            return None
        norm_path = _normalize(ev.pathname)
        home_path = _as_home_path(norm_path)
        for rule in self._rules.labels.values():
            if rule.matches(norm_path, home_path):
                return rule.label
        return None

    # --- internals ---------------------------------------------------------------------------

    def _prune_reads(self, now_ns: int) -> None:
        cutoff = now_ns - self._read_first_window_ns
        if self._reads and self._reads[0].ts_ns < cutoff:
            self._reads = [r for r in self._reads if r.ts_ns >= cutoff]

    def _is_deduped(self, root: ProcKey, label: str, domain: str, ts_ns: int) -> bool:
        last = self._last_flow_ns.get((root, label, domain))
        return last is not None and ts_ns - last < self._dedupe_ns

    def _emit_flow(
        self,
        *,
        label: str,
        root: ProcKey,
        reader: str,
        connector: str,
        connector_key: ProcKey,
        domain: str,
        chain: tuple[str, ...],
        ts_ns: int,
    ) -> Flow:
        self._last_flow_ns[(root, label, domain)] = ts_ns
        log.info("taint: %s -> %s -> %s (root %s)", label, reader, domain, root)
        return Flow(
            label=label,
            root=root,
            reader=reader,
            connector=connector,
            domain=domain,
            chain=chain,
            ts_ns=ts_ns,
            connector_key=connector_key,
        )

    def _live_connector_for(self, root: ProcKey, reader_key: ProcKey) -> tuple[Node, _LiveConn] | None:
        """Find a live process in ``root`` holding an AI connection (prefer ``reader_key``)."""
        best: tuple[Node, _LiveConn] | None = None
        for conn_key, conn in list(self._live_conns.items()):
            conn_node = self._tree.get(conn_key)
            if conn_node is None or conn_node.exited_ns is not None:
                self._live_conns.pop(conn_key, None)
                continue
            if self._root_of(conn_key) != root:
                continue
            # A policy refresh may have removed this domain since the connect: it is no longer
            # an AI destination, so the live connection must not produce flows (T50 fix round).
            if self._ai_destination_for(conn.domain) is None:
                continue
            if conn_key == reader_key:
                return conn_node, conn
            if best is None or conn.ts_ns > best[1].ts_ns:
                best = (conn_node, conn)
        return best

    def _observe_open(self, ev: FileOpen, node: Node) -> list[Flow]:
        # A read matches at most one label, so it completes at most one flow.
        label = self.read_label(ev)
        if label is None:
            return []

        self._prune_reads(ev.ts_ns)
        chain = tuple(self._tree.chain(node.key, MAX_CHAIN_LENGTH))
        root = self._root_of(node.key)

        flows: list[Flow] = []
        if root is not None:
            live = self._live_connector_for(root, node.key)
            if live is not None:
                conn_node, conn = live
                if not self._is_deduped(root, label, conn.domain, ev.ts_ns):
                    flows.append(self._emit_flow(
                        label=label,
                        root=root,
                        reader=node.identity,
                        connector=conn_node.identity,
                        connector_key=conn_node.key,
                        domain=conn.domain,
                        chain=chain,
                        ts_ns=ev.ts_ns,
                    ))

        # Remember the read for read-first-connect-later (E67) or late enrollment (E63).
        # T69 / E141 / E164: keep it even when a live flow is deduped so a later connection
        # (to a different destination, or to the same one once dedupe expires) still counts.
        self._reads.append(
            _PendingRead(
                key=node.key,
                identity=node.identity,
                chain=chain,
                label=label,
                ts_ns=ev.ts_ns,
            )
        )
        return flows

    def _observe_connect(self, ev: Connect, node: Node) -> list[Flow]:
        if not ev.addr:
            return []
        ai_names = [
            dest
            # E89 (T33): only DNS answers received by the connecting process count.
            for n in self._netmap.names_for(ev.addr, ev.ts_ns, node.key, port=ev.port)
            if (dest := self._ai_destination_for(n)) is not None
        ]
        if not ai_names:
            return []
        domain = min(ai_names)  # deterministic if multiple AI names share an IP

        self._live_conns[node.key] = _LiveConn(domain=domain, ts_ns=ev.ts_ns)

        root = self._root_of(node.key)
        if root is None:
            return []

        # One flow per label read in this tree within the window (T18 fix round). The first
        # matching read of a label wins (oldest, since reads are kept in time order); emitting
        # it sets the (root, label, domain) dedupe (E141), so later reads of the same label are
        # skipped for that destination.
        self._prune_reads(ev.ts_ns)
        flows: list[Flow] = []
        for read in self._reads:
            if ev.ts_ns - read.ts_ns > self._read_first_window_ns:
                continue
            if self._root_of(read.key) != root:
                continue
            if self._is_deduped(root, read.label, domain, ev.ts_ns):
                continue
            flows.append(self._emit_flow(
                label=read.label,
                root=root,
                reader=read.identity,
                connector=node.identity,
                connector_key=node.key,
                domain=domain,
                chain=read.chain,
                ts_ns=ev.ts_ns,
            ))
        return flows
