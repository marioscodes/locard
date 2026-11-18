"""Track distinct workspace reads and child branches using bounded local keys.

Only timestamps and fixed-width path hashes are retained so qualification can
use a rolling window without keeping raw file paths.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from hashlib import blake2b
from typing import TypeVar

from sentinel_edr.events import FileOpen, ProcKey

K = TypeVar("K")

# B25y lock and descriptive study: unfitted source suffix and location proxies.
SOURCE = frozenset("c h cpp rs go py js ts tsx jsx java toml md json yaml yml sh".split())
LOCATIONS = ("/home/", "/workspace/", "/work/")
# B25y lock: unfitted exclusions based on pip-build matches and analogous dependencies.
DEPENDENCIES = frozenset(("site-packages", "node_modules", ".venv"))
# B25y implementation: fixed-width local digest, chosen as a storage budget.
PATH_KEY_BYTES = 16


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
        entries[key] = now
        entries.move_to_end(key)
        if len(entries) > cap:
            entries.popitem(last=False)

    def prune(self, cutoff: int) -> None:
        for entries in (self.reads, self.branches):
            while entries and next(iter(entries.values())) < cutoff:
                entries.popitem(last=False)
