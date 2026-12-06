"""Remember which domain names an IP address belongs to, learned from DNS answers.

    nm = NetMap(protect=lambda name: name in ai_domains)
    nm.apply(dns_event, asker)                              # for every Dns event
    nm.names_for(connect.addr, connect.ts_ns, asker, port=connect.port)  # for every Connect

Why it exists: a `Connect` event carries an IP and port. Enrollment (T9) and taint need to
know "did this process connect to an AI domain?", so the sensor keeps the DNS answers it
has seen and looks the IP up.

Why it is built this way:
- E31 (verified on recording `fakeai-dns`): the client process itself receives the DNS
  answer and connects right after. So the answers Tracee shows us are enough; we don't need
  to read the resolver's cache.
- Only names the client asked for count. Starting from the response's questions, we follow
  CNAMEs forward; every name reached is "solicited". An A/AAAA record for a solicited name
  maps its IP to that name and to every solicited name that leads to it through CNAMEs.
  So `api.x.com` CNAME `edge.cdn.net` A `1.2.3.4` maps `1.2.3.4` to both names, and a
  record the client never asked about (e.g. a stray `api.openai.com` CNAME) is ignored.
  Several names may CNAME to one target (fan-in), so CNAMEs are sets, walked with a
  visited set: that also stops CNAME loops, with no hop limit.
- One IP keeps every (name, asking process) seen for it, each with its own last-seen time,
  because CDN and Google anycast IPs are shared (E89, T33). `names_for` returns DNS names
  that `asker` itself resolved within the hold, plus seeds that match the IP and port (E102).
- The asker is the *process* (`ProcKey`, PID + start time), never the thread: glibc and Node
  resolve in a worker thread of the same process. `asker=None` (unknown) is stored nowhere.
  No `forget(key)` is needed because dead askers expire with the hold; memory is therefore
  bounded by answers per hold (one entry per `(name, asker)` per IP, with no per-IP asker cap
  — e.g. `curl` at 10/s for 15 min ≈ 9,000 askers on one IP), not by the 4096 IP cap alone.
- Ordering dependency: per-process attribution needs time-sorted events (the live path wraps
  the source in `reorder`, 100 ms hold; `replay` sorts). An answer written after its `Connect`
  in raw per-CPU order is missed unless reordered, so events counted as `late` or `forced` in
  `SourceStats` can lose the AI signal for that connect.
- Known misses (E89): `nscd`/`sssd` (where the answer reaches the app over a Unix socket),
  DoH, hard-coded IPs, and any connect to an IP resolved only by another process.
- E33: the table has a size cap. When full, the *unprotected* IP refreshed longest ago is
  dropped. An IP is protected while one of its names that passes `protect(name)` (enrollment:
  "is an AI domain") is still within the hold. Plain oldest-first would let a process look
  up thousands of junk names and push the AI entry out.
- E37: if every entry is protected and live, the *oldest protected* entry is dropped and a
  warning is logged; the new answer is always stored. Drop order: expired, then oldest
  unprotected, then oldest protected. Why: otherwise a rogue DNS server answering one AI
  domain with thousands of fake IPs could fill the table and make the sensor ignore the
  real answer that follows.

The data structure (two queues, so making room is O(1) and never rescans):
- `_unprotected`: OrderedDict addr -> entry, oldest refresh first. Making room pops the front.
- `_protected`: OrderedDict addr -> entry, ordered by `protected_until` (last time a
  protected name was seen + hold), earliest first; its front is the oldest protected
  entry, which E37 drops when there is no unprotected one left. Before each store, entries at the front
  whose protection has run out are moved to the back of `_unprotected` (or dropped, if all
  their names expired). Each entry is demoted at most once per protected answer, so the
  cost is amortized O(1).
- One approximation: a demoted entry joins `_unprotected` at the back, as if refreshed at
  the moment it was demoted. All its remaining names are still live, so it is never older
  than the hold; it may just be dropped a little later than strict oldest-first would.
- Both queues assume time does not go backwards much. `replay` sorts by time; live, Tracee
  is nearly sorted, and a small misorder only shifts eviction order slightly.
"""

from __future__ import annotations

import ipaddress
import logging
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .events import Dns, ProcKey

log = logging.getLogger(__name__)

# E33 (decided Mon 16), unverified: how long a name stays attached to an IP after its last
# DNS answer. Tracee gives no TTL; generous on purpose. Check on night-1 replays (B11).
DEFAULT_HOLD_NS = 15 * 60 * 10**9  # 15 minutes

# E33 (decided Mon 16), unverified: a guess. A dev laptop resolves a few hundred names an hour.
DEFAULT_MAX_ENTRIES = 4096


@dataclass
class _Entry:
    # E89 (T33): per-process attribution; expired (name, asker) pairs drop on store/demote.
    names: dict[str, dict[ProcKey, int]] = field(default_factory=dict)  # name -> {asker: last seen ns}
    protected_until: int | None = None  # set while the entry sits in `_protected`


def normalize_domain(name: str) -> str:
    """'API.OpenAI.com.' -> 'api.openai.com'."""
    return name.rstrip(".").lower()


def match_domain(name: str, domains: Iterable[str]) -> str | None:
    """Return the first (sorted) domain in ``domains`` that ``name`` equals or is a subdomain of."""
    norm = normalize_domain(name)
    for domain in sorted(normalize_domain(d) for d in domains):
        if domain and (norm == domain or norm.endswith("." + domain)):
            return domain
    return None


def parse_ip(addr: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP string, unwrapping IPv4-mapped IPv6 (``::ffff:a.b.c.d`` -> IPv4); None if invalid."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_valid_port(port: object) -> bool:
    """True if ``port`` is a non-bool TCP port integer in ``1..65535``."""
    return isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535


def _norm_addr(addr: str) -> str | None:
    """Canonical text of an IP; '::ffff:1.2.3.4' -> '1.2.3.4'. None if not an IP."""
    ip = parse_ip(addr)
    return str(ip) if ip is not None else None


def _walk(start: Iterable[str], edges: dict[str, set[str]]) -> set[str]:
    """Every name reachable from `start` through `edges` (start included). Loop-safe."""
    seen = set(start)
    todo = list(seen)
    while todo:
        for nxt in edges.get(todo.pop(), ()):
            if nxt not in seen:
                seen.add(nxt)
                todo.append(nxt)
    return seen


class NetMap:
    """IP -> {domain name: {asker: last seen ns}}, learned from DNS responses (E89)."""

    def __init__(
        self,
        protect: Callable[[str], bool] = lambda name: False,
        hold_ns: int = DEFAULT_HOLD_NS,
        max_entries: int = DEFAULT_MAX_ENTRIES,
    ) -> None:
        self._protect = protect
        self._hold_ns = hold_ns
        self._max_entries = max_entries
        self._unprotected: OrderedDict[str, _Entry] = OrderedDict()  # oldest refresh first
        self._protected: OrderedDict[str, _Entry] = OrderedDict()  # earliest protected_until first
        # E102: seeds never expire and match any asker at the same address and port.
        self._seeded: dict[tuple[str, int], set[str]] = {}

    def apply(self, ev: Dns, asker: ProcKey | None) -> None:
        """Learn IP -> names for ``asker`` from a DNS response. Questions and unknown askers ignored."""
        if asker is None or not ev.is_response:
            return
        forward: dict[str, set[str]] = {}  # CNAME name -> its targets
        reverse: dict[str, set[str]] = {}  # CNAME target -> names pointing to it
        for ans in ev.answers:
            if ans.type == "CNAME":
                src, dst = normalize_domain(ans.name), normalize_domain(ans.value)
                forward.setdefault(src, set()).add(dst)
                reverse.setdefault(dst, set()).add(src)
        solicited = _walk((normalize_domain(q) for q in ev.questions), forward)

        for ans in ev.answers:
            if ans.type not in ("A", "AAAA"):
                continue
            name = normalize_domain(ans.name)
            if name not in solicited:
                log.debug("netmap: ignoring unsolicited record for %s", name)
                continue
            addr = _norm_addr(ans.value)
            if addr is None:
                log.debug("netmap: skipping answer with bad address %r", ans.value)
                continue
            # The record's name plus every asked/intermediate name that CNAMEs to it.
            self._store(addr, _walk([name], reverse) & solicited, ev.ts_ns, asker)

    def seed(
        self,
        domain: str,
        addrs: Iterable[str],
        now_ns: int,
        *,
        ports: Iterable[int] = (443,),  # E108: HTTPS AI endpoints
        resolved_by_sensor: bool = True,
    ) -> None:
        """Seed address and port pairs for ``domain`` resolved by the sensor (E100, E102).

        Why: degraded ``/proc`` polling sees no DNS packets, so startup seeds private/loopback
        AI endpoints (E108). Seeds sit outside the dynamic LRU/expiry tables and never expire.
        They match any asking process at the seeded address and port.
        Only ``resolved_by_sensor=True`` is valid here because non-sensor resolutions need
        per-process DNS attribution (E89).
        """
        _ = now_ns  # kept in signature per E102; seeded entries do not expire
        if not resolved_by_sensor:
            raise ValueError("NetMap.seed requires resolved_by_sensor=True")
        ports = tuple(ports)
        if any(not is_valid_port(port) for port in ports):
            raise ValueError("NetMap.seed ports must be integers from 1 to 65535")
        norm_domain = normalize_domain(domain)
        if not norm_domain:
            return
        for raw_addr in addrs:
            addr = _norm_addr(raw_addr)
            if addr is None:
                log.debug("netmap: skipping seeded bad address %r for %s", raw_addr, domain)
                continue
            for port in ports:
                self._seeded.setdefault((addr, port), set()).add(norm_domain)

    def names_for(self, addr: str, now_ns: int, asker: ProcKey, port: int | None = None) -> frozenset[str]:
        """Recent DNS names for ``asker`` at this IP, plus seeds matching the IP and port."""
        key = _norm_addr(addr)
        if key is None:
            return frozenset()
        seeded = self._seeded.get((key, port)) if port is not None else None
        result: set[str] = set(seeded) if seeded is not None else set()
        entry = self._protected.get(key) or self._unprotected.get(key)
        if entry is not None:
            for n, askers in entry.names.items():
                seen = askers.get(asker)
                if seen is not None and now_ns - seen <= self._hold_ns:
                    result.add(n)
        return frozenset(result)

    # --- internals ---------------------------------------------------------------------

    def _store(self, addr: str, names: set[str], now_ns: int, asker: ProcKey) -> None:
        self._end_expired_protection(now_ns)
        entry = self._protected.get(addr) or self._unprotected.get(addr)
        if entry is None:
            if len(self._protected) + len(self._unprotected) >= self._max_entries:
                if self._unprotected:
                    self._unprotected.popitem(last=False)  # E33: oldest unprotected goes
                else:
                    # E37: every entry is a live protected one; the oldest protected goes.
                    old_addr, _ = self._protected.popitem(last=False)
                    log.warning(
                        "netmap: table full of protected entries (%d); dropped oldest %s",
                        self._max_entries, old_addr,
                    )
            entry = _Entry()
        self._drop_expired_names(entry, now_ns)
        for n in names:
            entry.names.setdefault(n, {})[asker] = now_ns

        if any(self._protect(n) for n in names):
            # A protected name was just seen: protected until it expires.
            entry.protected_until = now_ns + self._hold_ns
            self._unprotected.pop(addr, None)
            self._protected[addr] = entry
            self._protected.move_to_end(addr)
        elif entry.protected_until is not None:
            # Still protected by an earlier name: keep its place in `_protected`.
            self._protected[addr] = entry
        else:
            self._unprotected[addr] = entry
            self._unprotected.move_to_end(addr)

    def _end_expired_protection(self, now_ns: int) -> None:
        """Move entries whose protected names have all expired out of `_protected`."""
        while self._protected:
            addr, entry = next(iter(self._protected.items()))
            assert entry.protected_until is not None
            if now_ns <= entry.protected_until:
                break  # the rest expire later
            del self._protected[addr]
            entry.protected_until = None
            self._drop_expired_names(entry, now_ns)
            if entry.names:  # unprotected names still live: keep them, now unprotected
                self._unprotected[addr] = entry
                self._unprotected.move_to_end(addr)

    def _drop_expired_names(self, entry: _Entry, now_ns: int) -> None:
        for n in list(entry.names):
            askers = entry.names[n]
            for asker in [a for a, seen in askers.items() if now_ns - seen > self._hold_ns]:
                del askers[asker]
            if not askers:
                del entry.names[n]
