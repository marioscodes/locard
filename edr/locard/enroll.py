"""Enrollment: decide which process trees the detectors score (T9).

    rules = load_ai_signal_rules()                      # config/ai_signals.toml + ai_domains.toml
    netmap = NetMap(protect=rules.is_ai_domain)
    enroll = Enrollment(tree, netmap, rules)
    node = tree.apply(ev)                               # for every event
    if node is not None:                                # None for a thread Fork (E6, E35)
        sig = enroll.observe(ev, node)
    enroll.root_of(key)                                 # the enrolled tree of a process, or None

Why it exists: only trees that show an AI signal are scored (E5). That keeps the detectors'
costly state small, and a detector never scores a tree it has no reason to suspect. The risk is
the other side of the same coin: a tree that shows none of these signals is never looked at.

The three signals (E39), each reported by a LABEL, never a path (E34):
- ``ai_domain``: a ``Connect`` to an IP that the netmap (T5) learned from a DNS answer for an AI
  domain in ``ai_domains.toml``, matched exactly or as a subdomain (``eu.api.openai.com``).
  The label is the listed domain, so an attacker-chosen host name never becomes a label.
- ``model_file``: a ``FileOpen`` of a file matching a model suffix (``.gguf``) or path pattern
  (such as Ollama blobs, E107). When a file reader is injected (the live sensor), the file's
  first bytes (at most 8 bytes) must also match the format's magic. Replays pass no reader so
  they stay deterministic (E39) and trust the path rule. So does a live check that cannot read
  enough bytes (file missing, permission denied, or still being written and shorter than the
  magic, E60, E126), logging one warning per sensor: a missed AI tree is worse than scoring
  one extra tree (E5).
- ``ai_config``: a ``FileOpen`` of a known AI tool's config or credentials file. It replaces
  "AI key name in the environment": Tracee doesn't record the environment, and recording it
  would put secret values into the recordings.

The root rule (E39): the process that shows a signal becomes the enrolled root. Its existing
and future descendants belong to it. If an ancestor enrolls later, the two merge under the
higher root. Why this way: enrolling the parent instead would enroll the user's shell for every
``curl`` to an API.

How it is built: only the top roots are stored. ``root_of`` walks up the tree's parent links
and returns the enrolled ancestor it finds. So a child forked later needs no bookkeeping, and
existing descendants are covered the moment their ancestor enrolls. A merge moves the lower
root's signals into the new top root. Lists live in data files with a source per entry (R4).
"""

from __future__ import annotations

import fnmatch
import ipaddress
import logging
import os
import posixpath
import re
import stat
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from locard.config import config_path
from locard.events import AnyEvent, Connect, EnvKey, FileOpen, ProcKey
from locard.netmap import NetMap
from locard.tree import Node, ProcessTree

log = logging.getLogger(__name__)

# T9 card / E39, E107: four signal kinds, plus E103 env_key in degraded /proc mode.
AI_DOMAIN = "ai_domain"
MODEL_FILE = "model_file"
AI_CONFIG = "ai_config"
ENV_KEY = "env_key"
LOCAL_AI = "local_ai"

# A home directory in a FileOpen path: /root or /home/<user>. This is the Linux default layout
# (useradd's HOME=/home, FHS 3.0 for /root); a user with a home elsewhere is missed (unverified
# whether the demo machines have any).
_HOME_PREFIX = re.compile(r"^(?:/root|/home/[^/]+)/")

# E126 (T40b card): live magic checks read at most 8 bytes so they never read file contents.
MAX_MAGIC_READ_BYTES = 8

# Reads `size` bytes at `offset` of a file; returns None if the file can't be read.
# Injected by the live sensor only; replays pass nothing so replays stay deterministic (E39).
FileReader = Callable[[str, int, int], bytes | None]


def read_file_head(path: str, offset: int, size: int) -> bytes | None:
    """Read at most ``min(size, 8)`` bytes from ``offset``, or None on ``OSError`` (E126).

    Used only by live sources so the sensor can verify model-file magic bytes without reading
    file contents; replays pass no reader so they stay deterministic (E39).
    Opens non-blocking and reads regular files only, so a FIFO or device named like a model file
    can't block the sensor (source: review 2a, reproduced with mkfifo; sure).
    O_NOCTTY: a tty opened by a session leader without it becomes its controlling terminal, and
    closing it would SIGHUP the sensor (source: open(2); reproduced by the reviewer; sure).
    Pre-open stat: a device's driver open can have side effects, e.g. /dev/watchdog (unverified
    on our machines); stat follows symlinks, so a symlink to a regular file still works.
    """
    to_read = min(max(size, 0), MAX_MAGIC_READ_BYTES)
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        return os.pread(fd, to_read, offset)
    except OSError:
        return None
    finally:
        os.close(fd)


# --- rules -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class ModelFileRule:
    label: str  # e.g. "gguf"
    suffixes: tuple[str, ...]  # lower case, e.g. (".gguf",)
    magic: bytes  # empty = no magic check
    magic_offset: int
    patterns: tuple[str, ...] = ()  # E107: optional path patterns (e.g. Ollama sha256-* blobs)


@dataclass(frozen=True)
class AiConfigRule:
    label: str  # e.g. "claude-code-credentials"
    patterns: tuple[str, ...]  # "~/..." or absolute fnmatch patterns


@dataclass(frozen=True)
class EnvKeyRule:
    label: str  # e.g. "openai"
    names: frozenset[str]  # exact environment variable names (E103; never values)


@dataclass(frozen=True)
class LocalAiRule:
    label: str  # e.g. "ollama"
    ports: frozenset[int]
    vendor: str  # e.g. "Ollama"


@dataclass(frozen=True)
class AiSignalRules:
    ai_domains: frozenset[str]  # enrolling domains only; lower case, no trailing dot
    model_files: tuple[ModelFileRule, ...]
    ai_configs: tuple[AiConfigRule, ...]
    # E66/E70 (T17): EVERY listed domain -> vendor, enrolling or not. Defaults to empty so older
    # callers that build rules by hand still work.
    destinations: tuple[tuple[str, str], ...] = ()
    # E103 (T30): environment variable names -> label. Defaults to empty for older callers.
    env_keys: tuple[EnvKeyRule, ...] = ()

    local_ai: tuple[LocalAiRule, ...] = ()

    def ai_destination_for(self, name: str) -> str | None:
        """The listed AI domain (enrolling or not) that ``name`` equals or is a subdomain of.

        Same matching as ``ai_domain_for`` (E39). Taint uses this one (E66), so a domain that
        does not enroll (E61) is still a destination.
        """
        name = name.rstrip(".").lower()
        for domain, _vendor in sorted(self.destinations):  # sorted: the same answer on every run
            if name == domain or name.endswith("." + domain):
                return domain
        return None

    def vendor_for(self, name: str) -> str | None:
        """The vendor ("OpenAI", "Anthropic", "Google") of the listed domain matching ``name``."""
        domain = self.ai_destination_for(name)
        if domain is None:
            return None
        return dict(self.destinations)[domain] or None

    def ai_domain_for(self, name: str) -> str | None:
        """The listed AI domain that ``name`` equals or is a subdomain of, else None.

        ``api.openai.com.evil.net`` and ``notapi.openai.com`` don't match: a subdomain must end
        in "." + the listed domain.
        """
        name = name.rstrip(".").lower()
        for domain in sorted(self.ai_domains):  # sorted: the same answer on every run
            if name == domain or name.endswith("." + domain):
                return domain
        return None

    def is_ai_domain(self, name: str) -> bool:
        """For ``NetMap(protect=...)``: the same check as the ``ai_domain`` signal (T9 card)."""
        return self.ai_domain_for(name) is not None

    def local_ai_for(self, port: int) -> str | None:
        """The listed ``local_ai`` label for ``port``, or None (E107)."""
        for rule in sorted(self.local_ai, key=lambda r: r.label):
            if port in rule.ports:
                return rule.label
        return None

    def local_ai_vendor_for(self, label: str) -> str | None:
        """The vendor (e.g. "Ollama", "LM Studio") for a ``local_ai`` label, or None."""
        for rule in self.local_ai:
            if rule.label == label:
                return rule.vendor or None
        return None


def _check_label(kind: str, label: str) -> None:
    # E34: labels are what leaves the sensor, so they can't carry a path.
    if not label or "/" in label:
        raise ValueError(f"{kind}: bad label {label!r} (must be non-empty, without '/')")


def _check_source(kind: str, label: str, entry: dict) -> None:
    # R4 (E23): every list entry says where it comes from.
    if not str(entry.get("source", "")).strip():
        raise ValueError(f"{kind}.{label}: missing 'source'")


def _model_file_rule(label: str, entry: dict) -> ModelFileRule:
    _check_label(MODEL_FILE, label)
    _check_source(MODEL_FILE, label, entry)
    suffixes = tuple(s.lower() for s in entry.get("suffixes", []))
    patterns = tuple(entry.get("paths", []))
    if not suffixes and not patterns:
        raise ValueError(f"{MODEL_FILE}.{label}: need 'suffixes' or 'paths'")
    if not all(s.startswith(".") for s in suffixes):
        raise ValueError(f"{MODEL_FILE}.{label}: 'suffixes' entries must start with '.' like '.gguf'")
    if not all(p.startswith(("~/", "/", "*")) for p in patterns):
        raise ValueError(f"{MODEL_FILE}.{label}: 'paths' must be '~/...' or absolute patterns")
    return ModelFileRule(
        label=label,
        suffixes=suffixes,
        magic=bytes.fromhex(entry.get("magic_hex", "")),
        magic_offset=int(entry.get("magic_offset", 0)),
        patterns=patterns,
    )


def _ai_config_rule(label: str, entry: dict) -> AiConfigRule:
    _check_label(AI_CONFIG, label)
    _check_source(AI_CONFIG, label, entry)
    patterns = tuple(entry.get("paths", []))
    if not patterns or not all(p.startswith(("~/", "/", "*")) for p in patterns):
        raise ValueError(f"{AI_CONFIG}.{label}: 'paths' must be a non-empty list of '~/...' or absolute patterns")
    return AiConfigRule(label=label, patterns=patterns)


def _env_key_rule(label: str, entry: dict) -> EnvKeyRule:
    _check_label(ENV_KEY, label)
    _check_source(ENV_KEY, label, entry)
    names = tuple(str(n) for n in entry.get("names", []))
    if not names or any(not n or "=" in n for n in names):
        raise ValueError(f"{ENV_KEY}.{label}: 'names' must be a non-empty list of env variable names")
    return EnvKeyRule(label=label, names=frozenset(names))

def _local_ai_rule(label: str, entry: dict) -> LocalAiRule:
    _check_label(LOCAL_AI, label)
    _check_source(LOCAL_AI, label, entry)
    raw_ports = entry.get("ports", [])
    if not isinstance(raw_ports, list) or not raw_ports or not all(
        isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 for p in raw_ports
    ):
        raise ValueError(f"{LOCAL_AI}.{label}: 'ports' must be a non-empty list of TCP ports (1..65535)")
    vendor = entry.get("vendor", "")
    if not isinstance(vendor, str) or not vendor.strip():
        raise ValueError(f"{LOCAL_AI}.{label}: missing 'vendor'")
    return LocalAiRule(label=label, ports=frozenset(raw_ports), vendor=vendor.strip())


def _load_ai_domains(path: Path) -> tuple[frozenset[str], tuple[tuple[str, str], ...]]:
    """Read ai_domains.toml (T11c, T17): (enrolling domains, every domain with its vendor).

    ``enroll`` is optional and defaults to true; ``false`` keeps a domain as a taint destination
    only (E61, E66). ``address`` is not needed here (it is for fakeai.py).
    """
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    enrolling: set[str] = set()
    destinations: list[tuple[str, str]] = []
    for name, entry in data.get("domains", {}).items():
        domain = name.rstrip(".").lower()
        flag = entry.get("enroll", True)
        if not isinstance(flag, bool):
            raise ValueError(f"{path}: {name}: 'enroll' must be true or false")
        # vendor is not enforced here (tests build small files without it); the real file's
        # entries are checked by test_domains_file_valid. A missing vendor gives vendor_for -> "".
        vendor = entry.get("vendor", "")
        if not isinstance(vendor, str):
            raise ValueError(f"{path}: {name}: 'vendor' must be a string")
        destinations.append((domain, vendor))
        if flag:
            enrolling.add(domain)
    return frozenset(enrolling), tuple(destinations)


def load_ai_signal_rules(path: Path | None = None, domains_path: Path | None = None) -> AiSignalRules:
    """Read the signal rules (ai_signals.toml) and the AI domain list (ai_domains.toml).

    Defaults use ``config.config_path`` so one ``LOCARD_CONFIG`` environment variable
    controls every rule file (for example in the Docker image). Raises ValueError on an entry
    without a source, a label with "/", or an unknown section.
    """
    path = path if path is not None else config_path("ai_signals.toml")
    domains_path = domains_path if domains_path is not None else config_path("ai_domains.toml")

    data = tomllib.loads(path.read_text(encoding="utf-8"))
    unknown = set(data) - {MODEL_FILE, AI_CONFIG, ENV_KEY, LOCAL_AI}
    if unknown:
        raise ValueError(f"{path}: unknown sections {sorted(unknown)}")
    enrolling, destinations = _load_ai_domains(domains_path)
    return AiSignalRules(
        ai_domains=enrolling,
        destinations=destinations,
        model_files=tuple(_model_file_rule(k, v) for k, v in data.get(MODEL_FILE, {}).items()),
        ai_configs=tuple(_ai_config_rule(k, v) for k, v in data.get(AI_CONFIG, {}).items()),
        env_keys=tuple(_env_key_rule(k, v) for k, v in data.get(ENV_KEY, {}).items()),
        local_ai=tuple(_local_ai_rule(k, v) for k, v in data.get(LOCAL_AI, {}).items()),
    )


# --- matching (pure functions) ---------------------------------------------------------------


def _config_pattern_matches(pattern: str, path: str) -> bool:
    """Does a FileOpen path match one ai_config pattern? See ai_signals.toml for the rules."""
    if pattern.startswith("~/"):
        home = _HOME_PREFIX.match(path)
        if home is None:
            return False
        return fnmatch.fnmatchcase(path[home.end():], pattern[2:])
    return fnmatch.fnmatchcase(path, pattern)


def _ai_config_label(rules: AiSignalRules, path: str) -> str | None:
    path = posixpath.normpath(path)  # "/home/dev/./.claude//x" -> "/home/dev/.claude/x"
    for rule in rules.ai_configs:
        if any(_config_pattern_matches(p, path) for p in rule.patterns):
            return rule.label
    return None


def _model_file_matches(rule: ModelFileRule, norm_path: str) -> bool:
    if rule.suffixes and norm_path.lower().endswith(rule.suffixes):
        return True
    if rule.patterns and any(_config_pattern_matches(p, norm_path) for p in rule.patterns):
        return True
    return False


def _model_file_label(
    rules: AiSignalRules,
    path: str,
    read: FileReader | None,
    on_unreadable: Callable[[str], None] | None = None,
) -> str | None:
    """Return the matching model-file rule's label for ``path``, or None.

    Replays pass ``read=None`` so they stay deterministic (E39) and trust the path rule.
    In live mode, if the reader raises ``OSError``, returns ``None``, or returns fewer bytes
    than the magic needs (E60, E126), we trust the path rule (a missed AI tree is worse than
    scoring one extra tree, E5) and notify ``on_unreadable`` so the sensor logs once.
    """
    norm_path = posixpath.normpath(path)
    for rule in rules.model_files:
        if not _model_file_matches(rule, norm_path):
            continue
        if read is None or not rule.magic:
            return rule.label  # replay, or a format with no magic: trust the suffix/pattern (E39)
        try:
            head = read(path, rule.magic_offset, len(rule.magic))
        except OSError:
            head = None
        if head is None or len(head) < len(rule.magic):
            # Live, but the file is gone, unreadable, or too short to judge (a model still being
            # written has fewer bytes than the magic needs; E60). Trust the suffix/pattern: a
            # missed AI tree is worse than scoring one extra tree (enrollment is a gate, E5).
            if on_unreadable is not None:
                on_unreadable(rule.label)
            return rule.label
        if head == rule.magic:
            return rule.label
        log.debug("enroll: %s has a model path/suffix but not the %s magic", rule.label, rule.label)
    return None


def _is_loopback(addr: str) -> bool:
    """True for IPv4 127.0.0.0/8 and IPv6 ::1 (including IPv4-mapped ::ffff:127.0.0.0/8)."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return ip.is_loopback


# --- enrollment ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Signal:
    kind: str  # "ai_domain" | "model_file" | "ai_config" | "local_ai" | "behaviour"
    label: str  # a domain, a model format, a config label, or a local_ai label: never a path (E34)
    key: ProcKey  # the process that showed the signal
    ts_ns: int


class Enrollment:
    """Which processes belong to an enrolled tree, and the signals of each tree."""

    def __init__(
        self,
        tree: ProcessTree,
        netmap: NetMap,
        rules: AiSignalRules,
        read_file: FileReader | None = None,  # live sensor only; None keeps replays deterministic (E39)
    ) -> None:
        self._tree = tree
        self._netmap = netmap
        self._rules = rules
        self._read_file = read_file
        self._warned_unreadable_model = False  # E126: warn at most once per sensor
        self._roots: dict[ProcKey, list[Signal]] = {}  # top enrolled roots -> their signals
        self._seen: set[tuple[ProcKey, str, str]] = set()  # (process, kind, label) already signalled

    def observe(self, ev: AnyEvent, node: Node) -> Signal | None:
        """Check one event for an AI signal; call it after ``tree.apply(ev)`` with its node.

        Returns the new Signal, or None. A process repeating a signal it already showed (the
        same kind and label) returns None and is not stored again, so the lists stay small.
        One event can match several labels (a shared CDN IP answered for two AI domains): the
        first label this process has not shown yet is used, so an old label never hides a new
        one (review of T9). Any further new labels are taken on the process's next connect.
        """
        for kind, label in self._match(ev, node.key):
            if (node.key, kind, label) in self._seen:
                continue
            self._seen.add((node.key, kind, label))
            sig = Signal(kind=kind, label=label, key=node.key, ts_ns=ev.ts_ns)
            self._enroll(sig)
            log.info("enroll: %s %s from %s (%s)", kind, label, node.identity, node.key)
            return sig
        return None

    def observe_behaviour(self, key: ProcKey, ts_ns: int) -> None:
        """Enroll a previously unenrolled process on the B25y workspace rule."""
        self._enroll(Signal("behaviour", "workspace", key, ts_ns))

    def root_of(self, key: ProcKey) -> ProcKey | None:
        """The enrolled tree this process belongs to, or None if it is in none."""
        for ancestor in self._ancestors(key):
            if ancestor in self._roots:
                return ancestor  # only top roots are stored, so the first one found is it
        return None

    def signals(self, root: ProcKey) -> list[Signal]:
        """The signals of the tree enrolled at ``root``, oldest first. Empty if not a root."""
        return list(self._roots.get(root, []))

    def roots(self) -> list[ProcKey]:
        """Current top enrolled roots, oldest first."""
        return list(self._roots)

    def forget(self, key: ProcKey) -> None:
        """Drop ``key`` as a root (with its signals) and clear its seen-signal entries.

        Called when a process is pruned from the tree so ``_roots`` and ``_seen`` stay
        bounded over long runs. No-op for an unknown key.
        """
        self._roots.pop(key, None)
        self._seen.difference_update([entry for entry in self._seen if entry[0] == key])

    # --- internals ---------------------------------------------------------------------

    def _match(self, ev: AnyEvent, key: ProcKey) -> list[tuple[str, str]]:
        """Every (kind, label) this event shows, in a fixed order; empty if none."""
        if isinstance(ev, Connect):
            # One IP can carry several names (shared CDN IPs, T5), so collect every AI domain
            # resolved by this process (E89) or seeded for this address and port (E102).
            domains = {
                self._rules.ai_domain_for(n)
                for n in self._netmap.names_for(ev.addr, ev.ts_ns, key, port=ev.port)
            }
            domains.discard(None)  # names that are not AI domains
            matches = [(AI_DOMAIN, d) for d in sorted(domains)]  # sorted: same order every run
            if _is_loopback(ev.addr):
                local_label = self._rules.local_ai_for(ev.port)
                if local_label is not None:
                    matches.append((LOCAL_AI, local_label))
            return matches
        if isinstance(ev, FileOpen):
            label = _ai_config_label(self._rules, ev.pathname)
            if label is not None:
                return [(AI_CONFIG, label)]
            label = _model_file_label(
                self._rules,
                ev.pathname,
                self._read_file,
                on_unreadable=self._warn_unreadable_model,
            )
            if label is not None:
                return [(MODEL_FILE, label)]
        if isinstance(ev, EnvKey):
            ev_names = set(ev.names)
            return [
                (ENV_KEY, rule.label)
                for rule in self._rules.env_keys
                if rule.names & ev_names
            ]
        return []

    def _warn_unreadable_model(self, label: str) -> None:
        # E126: warn once per sensor so unreadable model blobs (e.g. owned by ollama) do not
        # flood logs; never log the path or file contents.
        if not self._warned_unreadable_model:
            self._warned_unreadable_model = True
            log.warning(
                "enroll: cannot verify %s magic (unreadable or short read); "
                "trusting path rule for model files",
                label,
            )

    def _ancestors(self, key: ProcKey) -> list[ProcKey]:
        """``key`` and its ancestors, nearest first, through the tree's parent links."""
        chain: list[ProcKey] = []
        current: ProcKey | None = key
        while current is not None and current not in chain:  # "not in chain": guard against a loop
            chain.append(current)
            node = self._tree.get(current)
            current = node.parent if node is not None else None
        return chain

    def _enroll(self, sig: Signal) -> None:
        """Add a signal to its tree, making its process a new root if it is in no tree yet."""
        root = self.root_of(sig.key)
        if root is not None:
            self._roots[root].append(sig)
            return
        # E39: a new root. Any existing root below it merges into it.
        merged = [sig]
        for lower in list(self._roots):
            if sig.key in self._ancestors(lower):
                merged.extend(self._roots.pop(lower))
                log.info("enroll: tree %s merged into %s", lower, sig.key)
        merged.sort(key=lambda s: s.ts_ns)
        self._roots[sig.key] = merged
