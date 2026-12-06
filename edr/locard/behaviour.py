"""Qualify process images for workspace enrollment, retain recent command history, and corroborate loop findings.

The B25y rule tracks reads and dispatch separately from the B25x prefix budget
so an evicted prefix does not prevent a process from qualifying later.
Only timestamps and fixed-width path hashes are retained so qualification can
use a rolling window without keeping raw file paths.
"""
from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field, replace
from hashlib import blake2b
from pathlib import Path
import tomllib
from typing import TypeVar

from locard.config import config_path, read_sourced_table
from locard.detectors.base import Finding
from locard.events import AnyEvent, Exec, Exit, FileOpen, Fork, ProcKey
from locard.tree import Node, ProcessTree

K = TypeVar("K")
V = TypeVar("V")

# Unit conversion, exact.
NS = 10**9
# B25y lock: unfitted maximum distance to the exec in a child branch.
WORKSPACE_DEPTH = 2
# B25v lock and E161: workspace is the approved context variant.
WORKSPACE_CONTEXT = "workspace"
# B25v lock: unfitted judgement, unverified as a likelihood ratio.
CONTEXT_BITS = 1.5

# B25y lock and descriptive study: unfitted source suffix and location proxies.
SOURCE = frozenset("c h cpp rs go py js ts tsx jsx java toml md json yaml yml sh".split())
LOCATIONS = ("/home/", "/workspace/", "/work/")
# B25y lock: unfitted exclusions based on pip-build matches and analogous dependencies.
DEPENDENCIES = frozenset(("site-packages", "node_modules", ".venv"))
# B25y implementation: fixed-width local digest, chosen as a storage budget.
PATH_KEY_BYTES = 16


def _lru_put(entries: OrderedDict[K, V], key: K, value: V, cap: int) -> V:
    """Insert or refresh ``key`` in ``entries`` and evict oldest items beyond ``cap``."""
    entries[key] = value
    entries.move_to_end(key)
    while len(entries) > cap:
        entries.popitem(last=False)
    return value


def file_key(event: FileOpen, *, exclude_dependencies: bool) -> bytes | None:
    path = event.pathname
    if not path.startswith(LOCATIONS) or path.rpartition(".")[2] not in SOURCE:
        return None
    if exclude_dependencies and any(part in DEPENDENCIES for part in path.split("/")[:-1]):
        return None
    return blake2b(path.encode("utf-8", errors="surrogatepass"), digest_size=PATH_KEY_BYTES).digest()


@dataclass
class WorkspaceEvidence:
    reads: OrderedDict[bytes, int] = field(default_factory=OrderedDict)
    branches: OrderedDict[ProcKey, int] = field(default_factory=OrderedDict)
    last_ns: int = 0

    @staticmethod
    def update(entries: OrderedDict[K, int], key: K, now: int, cap: int) -> None:
        _lru_put(entries, key, now, cap)

    def prune(self, cutoff: int) -> None:
        for entries in (self.reads, self.branches):
            while entries and next(iter(entries.values())) < cutoff:
                entries.popitem(last=False)


class LoopContext:
    """Apply causal workspace corroboration to at most one loop finding per image."""

    def __init__(self) -> None:
        self._workspace: dict[ProcKey, int] = {}
        self._used: set[ProcKey] = set()

    def observe_workspace(self, key: ProcKey, ts_ns: int) -> None:
        self._workspace.setdefault(key, ts_ns)

    def forget(self, key: ProcKey) -> None:
        self._workspace.pop(key, None)
        self._used.discard(key)

    def adjust(self, finding: Finding, emit_ns: int | None) -> Finding:
        root = finding.root
        if finding.detector != "agent_loop" or root is None or root in self._used:
            return finding
        now = finding.ts_ns if emit_ns is None else emit_ns
        workspace = self._workspace.get(root)
        if workspace is None or workspace > now:
            return finding
        self._used.add(root)
        return replace(
            finding,
            bits=finding.bits + CONTEXT_BITS,
            detail=f"+{CONTEXT_BITS:g} bits: workspace reader-dispatcher context (unfitted)",
        )


@dataclass(frozen=True)
class BehaviourConfig:
    # E157: ship enrollment off by default.
    enabled: bool = False
    # B25y lock: unfitted workspace thresholds and dependency exclusion.
    episode_s: float = 30.0
    workspace_reads: int = 8
    workspace_branches: int = 3
    workspace_exclude_dependencies: bool = True
    # B25y lock: unfitted storage and age budgets inherited from B25x.
    buffer_events: int = 128
    buffer_s: float = 30.0
    buffer_roots: int = 256
    # E161: ship the B25v context option off by default.
    loop_context: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if min(self.episode_s, self.buffer_s, self.buffer_roots,
               self.workspace_reads, self.workspace_branches) <= 0 or self.buffer_events < 0:
            raise ValueError("invalid workspace threshold or buffer budget")
        if self.loop_context not in ((), (WORKSPACE_CONTEXT,)):
            raise ValueError("loop_context must be [] or [\"workspace\"]")


def load_behaviour(config_dir: Path | None) -> BehaviourConfig:
    try:
        path = config_path("behaviour.toml", config_dir)
        with path.open("rb") as stream:
            raw = tomllib.load(stream)
    except FileNotFoundError:
        return BehaviourConfig()
    # Accept documented scalar assignments (e.g. enabled, loop_context) and E23 R4 sourced tables.
    values = {
        name: read_sourced_table(raw, path, name)["value"] if isinstance(entry, dict) else entry
        for name, entry in raw.items()
    }
    if "loop_context" in values:
        context = values["loop_context"]
        if not isinstance(context, list):
            raise ValueError("loop_context must be an array")
        values["loop_context"] = tuple(context)
    return BehaviourConfig(**values)


PrefixEvent = tuple[Fork | Exec, Node]


class Behaviour:
    def __init__(self, cfg: BehaviourConfig, tree: ProcessTree) -> None:
        self.cfg = cfg
        self.tree = tree
        self._images: set[ProcKey] = set()
        self._workspace: OrderedDict[ProcKey, WorkspaceEvidence] = OrderedDict()
        self._prefixes: OrderedDict[ProcKey, deque[PrefixEvent]] = OrderedDict()
        self._window_ns = int(cfg.episode_s * NS)
        self._prefix_ns = int(cfg.buffer_s * NS)

    def _update(self, root: Node, now: int, *, branch: ProcKey | None = None,
                opened: bytes | None = None) -> bool:
        if root.key not in self._images or root.exited_ns is not None:
            return False
        evidence = self._workspace.get(root.key)
        if evidence is None:
            evidence = _lru_put(self._workspace, root.key, WorkspaceEvidence(), self.cfg.buffer_roots)
        elif now < evidence.last_ns:
            # B25y drops late workspace observations to preserve event-time order.
            return False
        else:
            self._workspace.move_to_end(root.key)
        evidence.last_ns = now
        evidence.prune(now - self._window_ns)
        if branch is not None:
            evidence.update(evidence.branches, branch, now, self.cfg.workspace_branches)
        if opened is not None:
            evidence.update(evidence.reads, opened, now, self.cfg.workspace_reads)
        return (len(evidence.reads) >= self.cfg.workspace_reads
                and len(evidence.branches) >= self.cfg.workspace_branches)

    def observe(self, ev: AnyEvent, node: Node) -> list[ProcKey]:
        if isinstance(ev, Exit) and ev.process_exit:
            self.forget(node.key)
        if isinstance(ev, FileOpen) and not ev.writes and "O_RDONLY" in ev.flags:
            # B25y ScopedRead uses the existing FileOpen flag interpretation.
            key = file_key(ev, exclude_dependencies=self.cfg.workspace_exclude_dependencies)
            if key is not None and self._update(node, ev.ts_ns, opened=key):
                return [node.key]
        if not isinstance(ev, Exec):
            return []

        self.forget(node.key)
        self._images.add(node.key)
        matches: list[ProcKey] = []
        branch = node
        for _ in range(WORKSPACE_DEPTH):
            parent = self.tree.get(branch.parent) if branch.parent is not None else None
            if parent is None:
                break
            if self._update(parent, ev.ts_ns, branch=branch.key):
                matches.append(parent.key)
            branch = parent
        return matches

    def remember(self, ev: AnyEvent, node: Node) -> None:
        if not self.cfg.buffer_events or not isinstance(ev, (Exec, Fork)):
            return
        # B25x replay retains event type, time and the process edge; strip raw exec fields.
        event = replace(ev, pathname="", argv=(), cwd="", interpreter="", sha256="") if isinstance(ev, Exec) else ev
        snapshot = Node(node.key, node.parent, node.parent_identity_at_spawn, node.identity, None)
        # ProcessTree.ancestors guards against contradictory parent links.
        for current in (node, *self.tree.ancestors(node.key)):
            if current.key not in self._images or current.exited_ns is not None:
                continue
            prefix = self._prefixes.get(current.key)
            if prefix is None:
                prefix = _lru_put(
                    self._prefixes,
                    current.key,
                    deque(maxlen=self.cfg.buffer_events),
                    self.cfg.buffer_roots,
                )
            else:
                self._prefixes.move_to_end(current.key)
            self._trim(prefix, ev.ts_ns)
            prefix.append((event, snapshot))

    def _trim(self, prefix: deque[PrefixEvent], now: int) -> None:
        while prefix and now - prefix[0][0].ts_ns > self._prefix_ns:
            prefix.popleft()

    def expire(self, now: int) -> None:
        while self._workspace and next(iter(self._workspace.values())).last_ns < now - self._window_ns:
            self._workspace.popitem(last=False)
        for key, prefix in list(self._prefixes.items()):
            self._trim(prefix, now)
            if not prefix:
                del self._prefixes[key]

    def take(self, key: ProcKey, now: int) -> list[PrefixEvent]:
        prefix = self._prefixes.pop(key, ())
        return sorted(
            (entry for entry in prefix if 0 <= now - entry[0].ts_ns <= self._prefix_ns),
            key=lambda entry: entry[0].ts_ns,
        )

    def forget(self, key: ProcKey) -> None:
        self._images.discard(key)
        self._workspace.pop(key, None)
        self._prefixes.pop(key, None)
