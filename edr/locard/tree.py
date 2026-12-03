"""The process tree, and the identity of each process in it.

This module holds the sensor's process tree: one node per process, linked
to its parent, built from the reader's events (tasks T2-T4). It has
``identity()``, the name a node gets when it execs (T1 v2), and ``Node`` /
``ProcessTree`` with ``apply``, ``get`` and ``node_for`` (T2), and ``prune``,
which forgets old exited processes (T4).

The rule, in one paragraph (T1 v2 card; E9, E17, E18, E20, E22, E23, E27, E32).
The interpreter comes from ``pathname``, never ``argv[0]`` (E20); anything that
is not an interpreter (E18) is named by its file. For an interpreter, read the
arguments left to right: an inline-code flag, alone or inside a bundle (``-c``,
``-lc``, ``-pe``, ``--eval=...``), a lone ``-`` (stdin) or an inline
subcommand (``deno eval``) gives the bare interpreter (E17, E22, E36); a flag
that takes a value (``-W``, ``-I``) takes the rest of its bundle, or the next
argument, as that value (E36); ``-m`` (also ``-mX``, ``-um X``) gives the
module, if it is a valid module name; after ``--`` the next argument is the
script, if it clearly is one; otherwise the first argument that clearly is a
script wins: no whitespace, and either a known script suffix for that
interpreter or an explicit path (``/...``, ``./...``, ``../...``, ``~/...``)
(E27, E32). Nothing qualifies, or the name is empty, ``.`` or ``..`` -> bare
interpreter. The part after ``:`` must match ``[A-Za-z0-9._+-]+`` and the
whole result ``^[A-Za-z0-9._+:-]{1,64}$``, else the bare interpreter (E23 R1).
A plain binary whose file name fails that check, or is ``.``/``..``, is
``unknown`` (E36). Two plain-binary rules from identity.toml (E52): a file
named like a version inside a ``versions`` folder is named by the folder above
(``.../claude/versions/2.1.325`` -> ``claude``), and a multi-call binary gets
the basename of ``argv[0]`` appended, if safe (``claude:rg``).

Why it is built this way:

* Baselines and lineage are pooled per identity (E9), so the name must be
  stable across runs: ``node:claude``, ``python3:pytest``, plain ``git``.
* Identity leaves the laptop, so the last step is always the R1 check: only
  file-name characters, at most 64. Command text can never get through.
* When unsure we give the bare interpreter (E23 R2): a coarse name only loses
  detail, a wrong one leaks data or causes false alarms.
* There are no flag lists in the code (E23 R4). The per-interpreter facts
  (names, script suffixes, inline-code flags) live in
  ``edr/config/identity.toml``, each with its source. Because we look for
  what clearly IS a script instead of skipping flags that take values, we do
  not need a list of those flags. Known limitation: an explicit path given as
  a flag's value is taken as the script (``bash --rcfile /tmp/rc -c ls`` ->
  ``bash:rc``, BACKLOG B8).

``identity()`` is a pure function of its arguments and the rules. The default
rules are read from the TOML file once, on first use.
"""

from __future__ import annotations

import functools
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from locard.config import config_path
from locard.events import AnyEvent, Event, Exec, Exit, Fork, ProcKey

# E23 R1: what an identity may look like. File-name characters only, 1-64 long.
_SAFE_IDENTITY = re.compile(r"[A-Za-z0-9._+:-]{1,64}")

# E23 R1 (review): what the part after "interpreter:" may look like. Same
# characters but no ":", so a target cannot fake a second "a:b" level.
_SAFE_TARGET = re.compile(r"[A-Za-z0-9._+-]+")

# E23 R1 (review): a Python module name, dotted (http.server). Python docs,
# "Command line and environment", -m: "a valid module name". Sure.
_MODULE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")

# E36 (1): returned for a plain binary whose own file name fails the R1 check.
_UNSAFE_BINARY_NAME = "unknown"

# E27, E32b: the prefixes that make an argument an explicit path.
_PATH_PREFIXES = ("/", "./", "../", "~/")


@dataclass(frozen=True)
class InterpreterRule:
    """One ``[interpreter.X]`` table from identity.toml."""

    names: frozenset[str]  # basenames after the E20 version strip
    keep_major: bool  # E20: python3.12 -> python3
    suffixes: frozenset[str]  # E32a: known script suffixes
    inline_flags: frozenset[str]  # E17, E22: flags whose value is code (or stdin)
    value_flags: frozenset[str]  # E36: short flags that take a value (-W, -I)
    inline_subcommands: frozenset[str]  # review: deno eval
    module_flag: str | None  # python's -m; None if the interpreter has none
    long_value_flags: frozenset[str] = frozenset()  # long flags that always take a value


@dataclass(frozen=True)
class IdentityRules:
    """All interpreter rules, in file order, plus the E52 plain-binary rules."""

    interpreters: tuple[InterpreterRule, ...]
    # E52 (a): ".../<name>/<versions_folder>/<version>" -> <name>. None: rule off.
    versions_folder: str | None = None
    version_pattern: re.Pattern[str] | None = None
    # E52 (b): binaries that pick their tool by argv[0] (claude -> claude:rg).
    multicall: frozenset[str] = frozenset()


def load_identity_rules(path: str | Path) -> IdentityRules:
    """Read interpreter rules from a TOML file in the identity.toml format (E23 R4)."""
    with open(path, "rb") as f:
        data = tomllib.load(f)
    interpreters = []
    for table in data.get("interpreter", {}).values():
        interpreters.append(
            InterpreterRule(
                names=frozenset(table["names"]),
                keep_major=bool(table.get("keep_major", False)),
                suffixes=frozenset(table.get("suffixes", [])),
                inline_flags=frozenset(table.get("inline_flags", [])),
                value_flags=frozenset(table.get("value_flags", [])),
                inline_subcommands=frozenset(table.get("inline_subcommands", [])),
                module_flag=table.get("module_flag"),
                long_value_flags=frozenset(table.get("long_value_flags", [])),
            )
        )
    versioned = data.get("versioned_install")
    return IdentityRules(
        interpreters=tuple(interpreters),
        versions_folder=versioned["folder"] if versioned else None,
        version_pattern=re.compile(versioned["version_pattern"]) if versioned else None,
        multicall=frozenset(data.get("multicall", {}).get("names", [])),
    )


@functools.cache
def _default_rules() -> IdentityRules:
    """Load identity.toml once, the first time it is needed (location: config.py)."""
    return load_identity_rules(config_path("identity.toml"))


def _find_interpreter(base: str, rules: IdentityRules) -> tuple[str, InterpreterRule] | None:
    """Return (identity name, rule) if ``base`` is an interpreter, else None (E18, E20)."""
    # E20: drop trailing digits and dots: node20 -> node, python3.12 -> python.
    stem = base.rstrip("0123456789.")
    version = base[len(stem):]
    for rule in rules.interpreters:
        if stem in rule.names:
            if rule.keep_major and version[:1].isdigit():
                return stem + version[0], rule  # E20: python3.12 -> python3
            return stem, rule
    return None


def _script_name(arg: str, rule: InterpreterRule) -> str | None:
    """The script's file name, minus its suffix if it is a known one (E32a).

    None when nothing usable is left ("./", "/", "..", ".py", "..py"): R2, bare
    interpreter.
    """
    name = PurePosixPath(arg).name  # "" for "./" and "/"; ".." for "../"
    # Only the last suffix: run.server.py -> .py. Not PurePosixPath.suffix,
    # which treats ".py" as a dotfile with no suffix (review: ".py" -> ":.py").
    suffix = "." + name.rsplit(".", 1)[1] if "." in name else ""
    if suffix in rule.suffixes:
        name = name[: -len(suffix)]  # tool-1.2 stays tool-1.2 (E32a)
    if name in ("", ".", ".."):
        return None
    return name


def _is_clearly_a_script(arg: str, rule: InterpreterRule) -> bool:
    """No whitespace, and a known suffix or an explicit path (E27, E32)."""
    if arg == "" or any(ch.isspace() for ch in arg):
        return False  # whitespace means command text, not a file name
    if arg.startswith(_PATH_PREFIXES):
        return True  # E27: shebang agents arrive as "node /path/to/claude"
    # E32b: a relative path like ts-node/esm without a known suffix is not a script.
    return PurePosixPath(arg).suffix in rule.suffixes


def _what_it_runs(args: tuple[str, ...], rule: InterpreterRule) -> str | None:
    """Scan the arguments left to right; return the script or module name, or None."""
    i = 0
    while i < len(args):
        arg = args[i]
        next_arg = args[i + 1] if i + 1 < len(args) else None

        if arg == "--":
            # E22, narrowed by the review: after "--" the next argument is the
            # script, but only if it clearly is one (R1: "-- sk-secret" is not).
            if next_arg is not None and _is_clearly_a_script(next_arg, rule):
                return _script_name(next_arg, rule)
            return None

        if arg == "-":
            return None  # E36 (3): program from stdin, for every interpreter (R2)

        if arg.startswith("--"):
            # A long flag. "--eval=CODE" counts as "--eval" (E22).
            flag, equals, _ = arg.partition("=")
            if flag in rule.inline_flags:
                return None  # E17, E22: inline code -> bare interpreter
            # Only a listed flag without "=" consumes the next argument.
            i += 2 if not equals and flag in rule.long_value_flags else 1
            continue

        if arg.startswith("-"):
            # A short flag, maybe a bundle (-lc, -um) or with an attached value
            # (-cCODE, -mMOD, -Wignore). Read its letters left to right.
            skip_next = False
            for pos, letter in enumerate(arg[1:], start=1):
                flag = "-" + letter
                attached = arg[pos + 1:]  # the rest of the bundle after this letter
                if flag in rule.inline_flags:
                    return None  # E17, E22: -c, -lc, -pe, -cprint(1), bash -s
                if flag == rule.module_flag:
                    # E21: the module name is kept whole (http.server).
                    module = attached if attached else next_arg  # -mX, or -m X / -um X
                    return _valid_module(module)
                if flag in rule.value_flags:
                    # E36 (2): like CPython's getopt, a value flag takes the rest
                    # of the bundle (-Wmodule), or the next argument if nothing is
                    # attached (-W ignore). Its value is never read as a flag.
                    skip_next = attached == ""
                    break
            i += 2 if skip_next else 1
            continue

        if arg in rule.inline_subcommands:
            return None  # review: "deno eval CODE" -> bare interpreter

        if _is_clearly_a_script(arg, rule):
            return _script_name(arg, rule)  # the first clear script wins

        i += 1  # not a flag, not clearly a script ("run", "tsx", "lib"): skip it
    return None  # E17: nothing qualifies, e.g. a REPL


def _valid_module(module: str | None) -> str | None:
    """Return ``module`` if it is a valid dotted module name, else None (R1, review)."""
    if module is not None and _MODULE_NAME.fullmatch(module):
        return module
    return None


def _file_name(pathname: str, rules: IdentityRules) -> str:
    """The executed file's name; for a versioned install, its folder's (E52 a).

    ``.../claude/versions/2.1.325`` -> ``claude``: the file name is a version
    number and its folder is the ``versions`` folder from identity.toml. Any
    other path gives its own file name (``/opt/tools/2.1.325`` -> ``2.1.325``).
    """
    path = PurePosixPath(pathname)
    if (
        rules.versions_folder is not None
        and rules.version_pattern is not None
        and path.parent.name == rules.versions_folder
        and rules.version_pattern.fullmatch(path.name)
        and path.parent.parent.name  # "" for "/versions/1.0": no name above
    ):
        return path.parent.parent.name
    return path.name


def _multicall_name(base: str, argv: tuple[str, ...]) -> str:
    """``base:tool`` for a multi-call binary run as ``tool`` (E52 b), else ``base``.

    argv[0] can be faked, so it only adds detail after the name from pathname
    (E20), and it must pass the same R1 checks as a script name.
    """
    if not argv:
        return base
    tool = PurePosixPath(argv[0]).name  # "/home/agent/.local/bin/claude" -> claude
    if tool in ("", ".", "..", base) or not _SAFE_TARGET.fullmatch(tool):
        return base  # run under its own name, or an unsafe argv[0] (R1, R2)
    candidate = f"{base}:{tool}"
    return candidate if _SAFE_IDENTITY.fullmatch(candidate) else base


def identity(pathname: str, argv: tuple[str, ...], rules: IdentityRules | None = None) -> str:
    """Name a process by what it runs: ``git``, ``node:claude``, ``python3:http.server``.

    ``pathname`` is the executed file as the kernel reports it; ``argv`` is
    the command line. ``argv[0]`` is ignored (E20). ``rules`` defaults to
    edr/config/identity.toml.
    """
    if rules is None:
        rules = _default_rules()

    # E20: the file the kernel executed, not argv[0] (which the caller can fake).
    base = _file_name(pathname, rules)
    found = _find_interpreter(base, rules)
    if found is None:
        # E18: a plain binary, named by its file. R1 still applies: E36 (1);
        # "." and ".." are not names (review), and ":" is refused via
        # _SAFE_TARGET so a binary cannot pose as "interpreter:target" (while
        # _SAFE_IDENTITY keeps the 64-character limit).
        if base in (".", "..") or not _SAFE_TARGET.fullmatch(base) or not _SAFE_IDENTITY.fullmatch(base):
            return _UNSAFE_BINARY_NAME
        if base in rules.multicall:
            return _multicall_name(base, argv)  # E52 (b)
        return base
    name, rule = found

    # Skip argv[0]: set by the caller, can be faked (E20).
    target = _what_it_runs(argv[1:], rule)
    if target is None:
        return name  # E17, E22, R2: bare interpreter

    # E23 R1, always the last step: the target alone must be safe (no ":"),
    # and the joined name must be safe and at most 64 long; else bare interpreter.
    candidate = f"{name}:{target}"
    if _SAFE_TARGET.fullmatch(target) and _SAFE_IDENTITY.fullmatch(candidate):
        return candidate
    return name


# ---------------------------------------------------------------------------
# T2: the process tree.
#
# Why it is built this way:
#
# * Nodes are keyed by ProcKey(pid, start_ns), never by PID alone (E3), so a
#   reused PID gets a new node and the old one stays as it was.
# * The parent is fixed when the node is created (E4). Later events carry a
#   ppid that may be a reparented value (init or a subreaper), so we never
#   read ppid again, except as a hint for orphans (E14).
# * Every event is matched to its process through one dict, pid -> ProcKey
#   (E15). Event.pid is the thread group id, so events from any thread land
#   on the process node.
# * A PID STAYS in that dict after its process exits (E35 (1)). It leaves
#   only when a new process takes the PID (a fork, or a main-thread event
#   with a new start time, E35 (4)), or when prune (T4) removes the node.
#   Real-data reason: multi-threaded programs such as docker and runc report
#   a whole-process exit once PER THREAD, 2-5 times within ~1 ms. Removing
#   the PID at the first exit turned the later exits into false orphans:
#   9 false orphans and 4 overwritten nodes in 8 recordings; keeping the
#   PID gives 0 and 0 (Argon review, Sun 15).
# * A node is never replaced (E35 (2)): a fork or orphan event for a key we
#   already have updates that node, so children and exec identity survive
#   events that arrive in an unexpected order.
# * Unknown processes never crash the tree; they become orphans with
#   parent=None (E13). Input is assumed sorted by reader.replay() (E7).
#
# Health counters (E35 (5), ``ProcessTree.stats``). The tree rests on
# assumptions about Tracee; these count the times an assumption looked
# broken. Replay tests assert the first three are 0 on every recording:
#
# * entity_mismatches: an event's entity_id differs from its node's. Tracee's
#   entity_id was constant within every process lifetime in all 8
#   recordings (51k events, Sun 15), so a mismatch means the event was put
#   on the wrong node.
# * late_events: an event more than 10 ms after its process exited. Lines
#   are out of order by up to ~4 ms (E7), so later than that suggests the
#   PID map sent the event to a dead process.
# * midstream_orphans: an orphan created for a PID we saw being forked in
#   this recording. Such a process should already have a node.
# * reuses: a new process took a PID already in the map. Normal over long
#   runs; counted so a sudden burst is visible.
# ---------------------------------------------------------------------------

# E35 (3): an orphan's name must pass R1 (E23), the same check identity()
# applies in T1 v2: file-name characters only, 1-64 long. Pattern copied from
# the T1 v2 card in docs/TASKS.md; once T1 v2 is merged, use its constant.
_SAFE_NAME = re.compile(r"[A-Za-z0-9._+:-]{1,64}")

# E35 (5): an event this long after its process's exit counts as late.
# Unverified: 10 ms is ~2.5x the worst reordering seen in `smoke` (~4 ms,
# events.py docstring), chosen as a margin, not measured.
_LATE_AFTER_EXIT_NS = 10_000_000

# E130: a thread's Exit (tid != pid) gets a wider limit. Measured: such an
# Exit arrived 11.3-11.7 ms after its process's exit in 5 Claude Code runs and
# 11.2-11.8 ms in 3 of 33 Copilot CLI runs. 25 ms is ~2x the worst seen.
# The cause (kernel timing, since two unrelated runtimes show the same delay)
# is an inference, unverified.
_LATE_THREAD_EXIT_NS = 25_000_000


@dataclass
class Node:
    """One process in the tree."""

    key: ProcKey
    parent: ProcKey | None  # recorded at spawn (E4); None if unknown (E13, E14)
    parent_identity_at_spawn: str | None  # the parent's identity when it forked us (E12)
    identity: str  # current identity, changes on exec (E9)
    ppid_hint: int | None  # only for parent=None nodes: the ppid we first saw (E14)
    children: set[ProcKey] = field(default_factory=set)
    exited_ns: int | None = None  # set at the first whole-process exit (E6, E35 (1))
    # E35 (5): Tracee's entity_id from the node's first own event. None for a
    # forked child until its first event: a Fork does not carry the child's
    # entity_id (events.py docstring).
    entity_id: int | None = None


@dataclass
class TreeStats:
    """Health counters, see the comment block above (E35 (5))."""

    entity_mismatches: int = 0
    late_events: int = 0
    midstream_orphans: int = 0
    reuses: int = 0


class ProcessTree:
    """All processes seen so far, built one event at a time with ``apply``."""

    def __init__(self, identity_rules: IdentityRules | None = None) -> None:
        self._identity_rules = identity_rules
        self._nodes: dict[ProcKey, Node] = {}  # every node ever seen, live or exited (E3)
        self._by_pid: dict[int, ProcKey] = {}  # pid -> latest process holding it (E15, E35 (1))
        self._forked_pids: set[int] = set()  # PIDs forked inside this recording (midstream_orphans)
        self._execed: set[ProcKey] = set()  # nodes whose identity came from their own Exec
        self.stats = TreeStats()

    def get(self, key: ProcKey) -> Node | None:
        """Return the node for ``key``, or None if the tree has never seen it."""
        return self._nodes.get(key)

    def ancestors(self, key: ProcKey) -> list[Node]:
        """Return the parents of ``key``, nearest first, ending at the root.

        Follows ``Node.parent`` (E4) in a plain loop, so a very deep tree
        cannot hit the recursion limit. It stops at a node whose parent is
        None (an orphan, E13) or whose parent is no longer in the tree. A key
        that is not in the tree: Q-48 is open; this reads ``self._nodes[key]``
        directly and nothing here decides that case.
        """
        result: list[Node] = []
        node = self._nodes[key]
        seen = {key}  # a contradictory fork could make a cycle; stop at the first repeat
        while node.parent is not None and node.parent not in seen:
            parent = self._nodes.get(node.parent)
            if parent is None:
                break
            seen.add(node.parent)
            result.append(parent)
            node = parent
        return result

    def descendants(self, key: ProcKey) -> list[Node]:
        """Return every child, grandchild and so on of ``key``, in no set order.

        A plain loop with a to-do list instead of recursion. ``key`` itself is
        not included. Children missing from the tree are skipped. Unknown
        ``key``: see Q-48 in ``ancestors``.
        """
        result: list[Node] = []
        todo = [self._nodes[key]]
        seen = {key}  # each node once, and a cycle cannot loop
        while todo:
            node = todo.pop()
            for child_key in node.children:
                if child_key in seen:
                    continue
                child = self._nodes.get(child_key)
                if child is not None:
                    seen.add(child_key)
                    result.append(child)
                    todo.append(child)
        return result

    def chain(self, key: ProcKey, max_len: int = 16) -> list[str]:
        """Return identities from the root to ``key``, at most ``max_len``.

        Each ancestor is named by the identity it had when it spawned the
        child below it (``parent_identity_at_spawn``, E12), so a parent that
        exec'd later does not rewrite history. The last entry is the current
        identity of ``key``. A longer chain keeps the ``max_len`` entries
        nearest the process (E19). Unknown ``key``: see Q-48 in ``ancestors``.
        """
        node = self._nodes[key]
        names = [node.identity]  # built nearest first, reversed at the end
        seen = {key}  # stop at the first repeat (cycle from a contradictory fork)
        while node.parent is not None and node.parent not in seen and len(names) < max_len:
            parent = self._nodes.get(node.parent)
            if parent is None:
                break
            seen.add(node.parent)
            if node.parent_identity_at_spawn is not None:
                names.append(node.parent_identity_at_spawn)
            else:
                names.append(parent.identity)  # not expected: set with parent (T2)
            node = parent
        names.reverse()
        return names

    def node_for(self, ev: AnyEvent) -> Node:
        """Return the process node ``ev`` belongs to, creating an orphan if unknown.

        Found through the pid -> ProcKey map (E15), so an event from any
        thread of the process finds the same node.
        """
        key = self._by_pid.get(ev.pid)
        if key is None:
            node = self._orphan(ev)  # E13: never seen this PID
        elif ev.tid == ev.pid and ev.thread_start_ns > key.start_ns:
            # E35 (4): the main thread's start time IS the process start time
            # (events.py docstring). A LATER one means a new process now holds
            # this PID and we missed its fork. An EARLIER one is the same
            # process: an orphan made from a worker thread's event is keyed by
            # that thread's start, and a process starts before its threads.
            self.stats.reuses += 1
            node = self._orphan(ev)
        else:
            node = self._nodes[key]
        self._check(node, ev)
        return node

    def apply(self, ev: AnyEvent) -> Node | None:
        """Update the tree with one event and return the node it belongs to.

        A process Fork returns the child; a thread Fork returns None; every
        other event returns ``node_for(ev)`` (E35).
        """
        if isinstance(ev, Fork):
            return self._apply_fork(ev)

        node = self.node_for(ev)
        if isinstance(ev, Exec):
            # E3: exec keeps the key (same PID and start time); E9: identity changes.
            node.identity = identity(ev.pathname, ev.argv, self._identity_rules)
            self._execed.add(node.key)
        elif isinstance(ev, Exit) and ev.process_exit and node.exited_ns is None:
            # E6: only a whole-process exit ends it. E35 (1): it can be reported
            # once per thread, so keep the first time and leave the PID mapped.
            node.exited_ns = ev.ts_ns
        return node

    def _apply_fork(self, ev: Fork) -> Node | None:
        """Handle a Fork: a new child process, or a new thread (ignored)."""
        if ev.is_thread:
            return None  # E6: a new thread is not a new process
        # T2 card note: find the parent by ev.pid through the map (E15), NOT
        # by (parent_pid, parent_start_ns): parent_start_ns is the start of
        # the parent THREAD (events.py docstring).
        parent = self.node_for(ev)

        old_key = self._by_pid.get(ev.child_pid)
        if old_key is not None and old_key != ev.child:
            self.stats.reuses += 1  # E3: the PID belonged to an earlier process

        child = self._nodes.get(ev.child)
        if child is None:
            child = Node(
                key=ev.child,
                parent=parent.key,  # E4: fixed now, never updated from later ppid values
                parent_identity_at_spawn=parent.identity,  # E12
                identity=parent.identity,  # E11: a fork without exec keeps the parent's identity
                ppid_hint=None,  # E14: only orphans get a hint
            )
            self._nodes[child.key] = child
        else:
            # E35 (2): the child's own events came first and made an orphan.
            # Fill in what only the fork knows; keep children, exited_ns and
            # entity_id.
            child.parent = parent.key  # E4
            child.parent_identity_at_spawn = parent.identity  # E12
            child.ppid_hint = None  # E14: no longer an orphan
            if child.key not in self._execed:
                child.identity = parent.identity  # E11; an identity from Exec is kept
        parent.children.add(child.key)
        # E15: the child now holds this PID; an earlier holder's node stays in _nodes (E3).
        self._by_pid[ev.child_pid] = child.key
        self._forked_pids.add(ev.child_pid)
        return child

    def prune(self, now_ns: int, grace_ns: int = 60_000_000_000) -> list[ProcKey]:
        """Forget exited processes nobody needs any more; return their keys (T4).

        A node is removed when (E16, draft; E80):

        * it has exited (E6), at least ``grace_ns`` ago: ``now_ns - exited_ns
          >= grace_ns``. The default 60 s is E16's guess (unverified), to be
          tuned on recordings;
        * and no live process remains below it. An exited parent of a live
          child is kept, because ``chain()`` needs it for taint (E16).

        Removal goes bottom-up, so one call removes a whole exited subtree
        (E80): we start from the old exited leaves; removing a leaf takes it
        out of its parent's ``children``, and if that parent is old and exited
        and now has no children left, it is removed next. A live node is
        never removed, so nothing above a live process is either.

        The keys come back, children before parents, so the caller can tell
        the detectors to forget them (E80). A cycle from a contradictory fork
        never becomes a leaf, so it is kept and the loop still ends.
        """

        def old_enough(node: Node) -> bool:
            # E80: inclusive boundary; a live node (exited_ns None) never is.
            return node.exited_ns is not None and now_ns - node.exited_ns >= grace_ns

        # Start with the old exited leaves; parents join the to-do list as
        # their last child goes.
        todo = [node for node in self._nodes.values() if not node.children and old_enough(node)]
        removed: list[ProcKey] = []
        while todo:
            node = todo.pop()
            self._remove(node)
            removed.append(node.key)
            parent = self._nodes.get(node.parent) if node.parent is not None else None
            if parent is not None and not parent.children and old_enough(parent):
                todo.append(parent)
        return removed

    def _remove(self, node: Node) -> None:
        """Delete one node and every reference to its key (T4, no dangling keys)."""
        del self._nodes[node.key]
        if node.parent is not None and node.parent in self._nodes:
            self._nodes[node.parent].children.discard(node.key)
        # E15, E80: clear the PID only if it still points to this node. If a
        # newer process took the PID (E3), its mapping must stay.
        if self._by_pid.get(node.key.pid) == node.key:
            del self._by_pid[node.key.pid]
        self._execed.discard(node.key)
        # _forked_pids holds PIDs, not keys, and means "forked at some point
        # in this run" (midstream_orphans); prune leaves it as it is.

    def _orphan(self, ev: Event) -> Node:
        """Return the node for an event whose process we have no fork for (E13, E14)."""
        # Key (T2 card): (pid, thread_start_ns). When tid != pid this is only
        # the thread's start time; harmless, because later events find the
        # node through self._by_pid, not by rebuilding the key.
        key = ProcKey(ev.pid, ev.thread_start_ns)
        node = self._nodes.get(key)
        if node is None:  # E35 (2): an existing node is reused, never replaced
            if ev.pid in self._forked_pids:
                self.stats.midstream_orphans += 1  # E35 (5)
            node = Node(
                key=key,
                parent=None,  # E13, E14: parent unknown
                parent_identity_at_spawn=None,
                # E35 (3): comm (the only name the event carries) if it passes R1.
                identity=ev.comm if _SAFE_NAME.fullmatch(ev.comm) else "unknown",
                ppid_hint=ev.ppid,  # E14: a hint only, it may already be reparented (E4)
            )
            self._nodes[key] = node
        self._by_pid[ev.pid] = key
        return node

    def _check(self, node: Node, ev: Event) -> None:
        """Update the health counters for one event on its node (E35 (5))."""
        if node.entity_id is None:
            node.entity_id = ev.entity_id  # first own event of this node
        elif ev.entity_id != node.entity_id:
            self.stats.entity_mismatches += 1
        # E130: decided on tid != pid (a non-leader thread), not on process_exit.
        is_thread_exit = isinstance(ev, Exit) and ev.tid != ev.pid
        limit = _LATE_THREAD_EXIT_NS if is_thread_exit else _LATE_AFTER_EXIT_NS
        if node.exited_ns is not None and ev.ts_ns - node.exited_ns > limit:
            self.stats.late_events += 1
