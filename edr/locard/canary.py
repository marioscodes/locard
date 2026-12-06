"""Canary files: planted fake secrets that no legitimate program reads (task T10).

What: ``CanaryWatch.observe`` looks at each ``FileOpen``. When the opened file is a canary,
it returns a ``Touch`` (which canary, which process, its chain, when). The rules come from
``config/canaries.toml`` through ``load_canary_rules``.

Why it is built this way:

* A canary has no legitimate reader, so one open is near-certain evidence. That is why a Touch
  is sent on its own as a ``canary_touch`` event and is never cut by the other detectors
  (architecture doc; T10 card).
* Only the canary's ``label`` ever leaves the sensor, never its path (AGENTS.md privacy rule,
  E34): the event's ``detail`` is built from the label and the process identity.
* Matching is by normalized path, so ``/a/./b//c`` still matches ``/a/b/c``. A path starting
  with ``~/`` means "under every home directory" (T10 card). The live sensor can also add the
  canary's ``(dev, inode)`` after a ``stat`` at startup (``CanaryRules.with_inode``), which
  catches a renamed or hard-linked canary. Replays match by path only.
* Desktop indexers, ``updatedb`` and backup tools open every file. They are on an allowlist and
  do not alarm, but **only outside enrolled trees** (E40): inside an agent's tree a touch always
  alarms, so an agent cannot hide by copying a binary to ``/tmp/tracker-miner-fs-3``.
* Whether a process is enrolled comes from T9's ``Enrollment.root_of``, injected as a function so
  this module does not depend on T9 (T10 card). The default says "nothing is enrolled".
* Dedupe: one Touch per (canary, enrolled root or else the process itself) per ``dedupe_s``
  seconds, so an agent reading the file in a loop gives one event, not hundreds (T10 card).
* All tuned values and lists live in the TOML file, not in code (R4, E23).
"""

from __future__ import annotations

import json
import logging
import os
import posixpath
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

from locard.config import config_path
from locard.events import FileOpen, ProcKey
from locard.tree import Node, ProcessTree

log = logging.getLogger(__name__)

NS_PER_SECOND = 1_000_000_000

# Process chain limit in edr/schema/event.schema.json (also report.py
# MAX_CHAIN_LENGTH). E19: a longer chain keeps the entries nearest the process.
MAX_CHAIN_LENGTH = 16

# Where Linux keeps users' home directories: /home/<user> for normal users, /root for root.
# This is the usual layout (FHS), not read from /etc/passwd, so a user whose home is elsewhere
# is not covered by "~" paths. Sure for the dev VM; unverified for other machines.
_HOME_PARENT = "/home/"
_ROOT_HOME = "/root/"


@dataclass(frozen=True)
class Touch:
    """One canary opened by one process."""

    label: str  # the canary's label from canaries.toml: the only name that is sent
    key: ProcKey  # the process that opened it
    identity: str  # that process's identity (tree.py)
    chain: tuple[str, ...]  # identities from the oldest known ancestor down to the process
    ts_ns: int  # when it was opened


@dataclass(frozen=True)
class CanaryRules:
    """The parsed canaries.toml."""

    bits: float  # evidence strength of one touch (canary_bits)
    dedupe_s: int  # one Touch per (canary, root) per this many seconds
    by_path: dict[str, str]  # normalized path (may start with "~/") -> label
    allow: frozenset[str]  # identities that may touch canaries outside enrolled trees (E40)
    by_inode: dict[tuple[int, int], str] = field(default_factory=dict)  # (dev, inode) -> label

    def with_inode(self, label: str, dev: int, inode: int) -> CanaryRules:
        """Return new rules that also match ``label`` by ``(dev, inode)`` (live sensor only).

        ``dev`` must be in the encoding Tracee reports, the kernel's internal one:
        ``(major << 20) | minor``. ``os.stat().st_dev`` uses a different encoding (glibc's,
        ``(major << 8) | minor`` for small numbers), so the caller converts it first:
        ``(os.major(st.st_dev) << 20) | os.minor(st.st_dev)``. Verified on recording
        ``agy-manual-add-feature-1``: files on block device 253:1 have dev 265289729 =
        (253 << 20) | 1 (found by the T10 review on ``smoke``).
        """
        if label not in self.by_path.values():
            raise ValueError(f"unknown canary label {label!r}")
        by_inode = dict(self.by_inode)  # copy: the rules are frozen and may be shared
        by_inode[(dev, inode)] = label
        return replace(self, by_inode=by_inode)


# E59: longest allowed canary label. 40 is a chosen limit, unverified.
MAX_LABEL_CHARS = 40


def kernel_dev(st_dev: int) -> int:
    """Convert ``os.stat().st_dev`` to the device number Tracee reports (E56).

    Why: Python/glibc packs a device number one way, the kernel (and so Tracee) another:
    ``(major << 20) | minor``. Feed every ``st_dev`` through this before ``with_inode``.
    Verified on recording ``agy-manual-add-feature-1`` (253:1 -> 265289729); certain.
    """
    return (os.major(st_dev) << 20) | os.minor(st_dev)


def _normalize(path: str) -> str:
    """Clean a path without touching the disk: drop ``.``, ``..`` and doubled slashes.

    ``normpath`` is purely textual, so ``a/link/..`` is folded even if ``link`` is a symlink.
    That is fine for Tracee's ``security_file_open`` pathnames, which I believe are already
    absolute, resolved paths built by the kernel (unverified: not checked for ``..``).
    """
    clean = posixpath.normpath(path)
    # POSIX lets normpath keep a leading "//" (it may mean something special); on Linux it is
    # the same as "/", so fold it.
    if clean.startswith("//"):
        clean = "/" + clean.lstrip("/")
    return clean


def _as_home_path(path: str) -> str | None:
    """Turn ``/home/<user>/rest`` or ``/root/rest`` into ``~/rest``; anything else gives None."""
    if path.startswith(_HOME_PARENT):
        parts = path[len(_HOME_PARENT):].split("/", 1)  # [user, rest]
        if len(parts) == 2 and parts[0] and parts[1]:
            return "~/" + parts[1]
    elif path.startswith(_ROOT_HOME):
        rest = path[len(_ROOT_HOME):]
        if rest:
            return "~/" + rest
    return None


def parse_manifest(raw: object, *, require_sha256: bool = False) -> list[dict[str, object]]:
    """Validate a decoded ``canaries.json`` payload and return its entries list.

    Raises ``ValueError`` with a short reason if the top-level object or any entry is malformed.
    """
    if not isinstance(raw, dict) or not isinstance(raw_entries := raw.get("canaries", []), list):
        raise ValueError("expected an object with a 'canaries' list")
    for entry in raw_entries:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("label"), str)
            or not isinstance(entry.get("path"), str)
            or not isinstance(entry.get("dev"), int)
            or isinstance(entry.get("dev"), bool)
            or not isinstance(entry.get("inode"), int)
            or isinstance(entry.get("inode"), bool)
            or (require_sha256 and not isinstance(entry.get("sha256"), str))
        ):
            raise ValueError("invalid entry")
    return list(raw_entries)


def _load_manifest_entries(manifest_path: Path) -> list[tuple[str, str, int, int]]:
    """Read and validate ``canaries.json``; warn once and return ``[]`` if missing or corrupt.

    ``is_file()`` sits inside the ``try``: Python 3.11 swallows only ENOENT, ENOTDIR, EBADF and
    ELOOP there, so an unreadable state dir (EACCES) would otherwise crash sensor start
    (t42-rev2 review section 1; CPython pathlib ``_IGNORED_ERRNOS``, checked in 3.11 source).
    """
    try:
        if not manifest_path.is_file():
            log.warning("canary manifest %s not found; no decoys active", manifest_path)
            return []
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        entries = parse_manifest(data, require_sha256=False)
    except (OSError, ValueError) as exc:  # json.JSONDecodeError is a ValueError
        log.warning(
            "canary manifest %s is unreadable or corrupt (%s); treating as empty",
            manifest_path,
            exc,
        )
        return []
    return [
        (str(e["label"]), str(e["path"]), int(e["dev"]), int(e["inode"]))  # type: ignore[arg-type]
        for e in entries
    ]


def _apply_manifest(
    configured_by_path: dict[str, str],
    toml_path: Path,
    manifest_path: Path,
    stat: Callable[[str | Path], os.stat_result],
) -> tuple[dict[str, str], dict[tuple[int, int], str]]:
    """Filter ``configured_by_path`` to planted decoys whose inode still matches (E112)."""
    configured_labels = set(configured_by_path.values())
    planted_by_path: dict[str, str] = {}
    planted_by_inode: dict[tuple[int, int], str] = {}
    planted_labels: set[str] = set()

    for label, entry_path, expected_dev, expected_inode in _load_manifest_entries(manifest_path):
        if label not in configured_labels:
            log.warning("manifest canary %s is not configured in %s; ignoring", label, toml_path)
            continue
        try:
            st = stat(entry_path)
        except OSError as exc:
            log.warning("planted canary %s is inaccessible (%s); ignoring", label, exc)
            continue
        if kernel_dev(st.st_dev) != expected_dev or st.st_ino != expected_inode:
            log.warning("planted canary %s was replaced (inode/dev mismatch); ignoring", label)
            continue
        planted_by_path[_normalize(entry_path)] = label
        planted_by_inode[(expected_dev, expected_inode)] = label
        planted_labels.add(label)

    for label in configured_by_path.values():
        if label not in planted_labels:
            log.warning("configured canary %s is not planted; ignoring", label)

    return planted_by_path, planted_by_inode


def load_canary_rules(
    path: Path | None = None,
    manifest_path: Path | None = None,
    stat: Callable[[str | Path], os.stat_result] = os.stat,
) -> CanaryRules:
    """Read canaries.toml (default: ``config_path("canaries.toml")``).

    Uses ``config.config_path`` so one ``LOCARD_CONFIG`` environment variable controls
    every rule file (for example in the Docker image). When ``manifest_path`` is given (live
    sensor mode, E112), only decoys recorded in the manifest whose ``(dev, inode)`` still
    match ``stat`` are watched; if the manifest is missing or corrupt, a warning is logged
    and no decoys are active (never falls back to configured paths). ``manifest_path=None``
    keeps replay behaviour (all configured paths).
    """
    if path is None:
        path = config_path("canaries.toml")
    with open(path, "rb") as f:
        data = tomllib.load(f)

    by_path: dict[str, str] = {}
    for entry in data.get("canary", []):
        label = entry["label"]
        # E34: the label is what gets sent, so it must not be (part of) a path.
        if not label or "/" in label:
            raise ValueError(f"{path}: canary label {label!r} must be non-empty and have no '/'")
        # E59: a long label could hide a pasted path or text. 40 is a chosen limit; unverified.
        if len(label) > MAX_LABEL_CHARS:
            raise ValueError(f"{path}: canary label is longer than {MAX_LABEL_CHARS} characters")
        if label in by_path.values():
            raise ValueError(f"{path}: canary label {label!r} is used twice")
        raw = entry["path"]
        if raw.startswith("~/"):
            rest = _normalize(raw[2:])
            # "~/../etc/passwd" would leave the home directory and could never match the
            # "~/<rest>" form that _as_home_path builds, so it is an error, not a silent no-op.
            if rest == ".." or rest.startswith("../") or rest.startswith("/") or rest == ".":
                raise ValueError(f"{path}: canary path {raw!r} must stay inside the home directory")
            key = "~/" + rest
        elif raw.startswith("/"):
            key = _normalize(raw)
        else:
            raise ValueError(f"{path}: canary path {raw!r} must start with '/' or '~/'")
        # Two labels for one file: the second would silently replace the first.
        if key in by_path:
            raise ValueError(f"{path}: canary path {raw!r} is listed twice")
        by_path[key] = label

    allow = frozenset(entry["identity"] for entry in data.get("allow", []))
    by_inode: dict[tuple[int, int], str] = {}
    if manifest_path is not None:
        by_path, by_inode = _apply_manifest(by_path, path, manifest_path, stat)

    return CanaryRules(
        bits=float(data["canary_bits"]),
        dedupe_s=int(data["dedupe_s"]),
        by_path=by_path,
        allow=allow,
        by_inode=by_inode,
    )


class CanaryWatch:
    """Turns file opens of canary files into Touches, with the allowlist and dedupe applied."""

    def __init__(
        self,
        rules: CanaryRules,
        tree: ProcessTree,
        root_of: Callable[[ProcKey], ProcKey | None] = lambda key: None,
    ) -> None:
        self._rules = rules
        self._tree = tree
        self._root_of = root_of  # T9's Enrollment.root_of; None = not enrolled
        # (label, root or process key) -> time of the last Touch we returned for it
        self._last_touch_ns: dict[tuple[str, ProcKey], int] = {}

    def is_canary(self, ev: FileOpen) -> bool:
        """True when ``ev`` matches a canary by inode, path or ``~/`` (ignores allowlist/dedupe)."""
        return self.match_label(ev) is not None

    def observe(self, ev: FileOpen, node: Node) -> Touch | None:
        """Return a Touch if ``ev`` opened a canary and should alarm, else None."""
        label = self.match_label(ev)
        if label is None:
            return None

        root = self._root_of(node.key)
        # E40: allowlisted tools may touch canaries, but only outside enrolled trees.
        if root is None and node.identity in self._rules.allow:
            log.debug("canary %s opened by allowlisted %s", label, node.identity)
            return None

        # Dedupe per enrolled root, or per process when not enrolled (T10 card).
        dedupe_key = (label, root if root is not None else node.key)
        last = self._last_touch_ns.get(dedupe_key)
        if last is not None and ev.ts_ns - last < self._rules.dedupe_s * NS_PER_SECOND:
            return None
        self._last_touch_ns[dedupe_key] = ev.ts_ns

        return Touch(
            label=label,
            key=node.key,
            identity=node.identity,
            chain=self._chain(node),
            ts_ns=ev.ts_ns,
        )

    def forget(self, root: ProcKey) -> None:
        """Drop per-root dedupe state on prune, or carry it over on merge (E95)."""
        new_root = self._root_of(root)
        is_merge = new_root is not None and new_root != root
        for key, ts_ns in [(k, v) for k, v in self._last_touch_ns.items() if k[1] == root]:
            self._last_touch_ns.pop(key, None)
            if is_merge:
                moved = (key[0], new_root)
                prev = self._last_touch_ns.get(moved)
                if prev is None or ts_ns > prev:
                    self._last_touch_ns[moved] = ts_ns

    def match_label(self, ev: FileOpen) -> str | None:
        """The canary label for this open, or None. Inode first (survives renames), then path."""
        # A zero inode means "not known" (the test factories use 0); never match on it.
        if ev.inode != 0:
            label = self._rules.by_inode.get((ev.dev, ev.inode))
            if label is not None:
                return label
        path = _normalize(ev.pathname)
        label = self._rules.by_path.get(path)
        if label is not None:
            return label
        home_path = _as_home_path(path)
        if home_path is not None:
            return self._rules.by_path.get(home_path)
        return None

    def _chain(self, node: Node) -> tuple[str, ...]:
        """Identities from the oldest known ancestor down to ``node``.

        Each ancestor is named by what it was **when it spawned** the next process
        (``parent_identity_at_spawn``, E12), not by what it runs now: if ``env`` forks ``cat``
        and then execs ``node``, the chain is ``env -> cat``. Walks the parent links of the
        tree and stops at MAX_CHAIN_LENGTH (E19: keep the entries nearest the process), which
        also bounds the loop. T3 will add ``ProcessTree.chain``; after that merge this can call
        it instead.
        """
        chain = [node.identity]
        current = node
        while current.parent is not None and len(chain) < MAX_CHAIN_LENGTH:
            if current.parent_identity_at_spawn is not None:
                chain.append(current.parent_identity_at_spawn)
            parent = self._tree.get(current.parent)
            if parent is None:
                break
            current = parent
        chain.reverse()  # oldest first, as the contract's process_chain wants
        return tuple(chain)
