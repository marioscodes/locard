"""B23 (T49): would a behaviour rule enroll Copilot CLI with zero vendor knowledge? Offline only.

What it does:
- Pass 1 (``candidate_roots``): replay a recording into a ``ProcessTree`` and find processes
  that behave like an agent calling a model: >= ``n_conn`` outbound connects to one
  non-loopback host on port 443 over >= ``span_s`` seconds, with >= ``n_children`` child execs
  started between the first and last of those connects (ask -> act -> ask).
- Pass 2 (``run_recording``): replay the same recording through the normal ``Pipeline`` with a
  temporary ``ai_domains.toml`` that lists ONLY the candidate hosts (``enroll = true``) and no
  vendor entries. The existing detectors (agent loop, fusion, taint) then decide.
- ``format_report`` prints the numbers; ``--grid`` picks the thresholds on the tune split only.

Why it is built this way: the shipped sensor stays untouched (freeze week), so the experiment
only feeds the public pipeline a different domains file. Honest limit: pass 2 enrolls EVERY
tree that talks to a candidate host, not only the candidate tree.

Decisions: E128 (Copilot is never used to tune), E132 (tune split = agy + Claude Haiku with an
odd seed), E118 (tune split only for numbers), E121 (false alarm = agent_detected, taint_flow
or canary_touch; local_model is inventory), E46 (probe runs never enter any number).

Usage (from edr/):
    python -m tools.behav_enroll --recordings recordings/ [--n-conn 3 --span-s 20 --n-children 2]
    python -m tools.behav_enroll --recordings recordings/ --grid
"""

from __future__ import annotations

import argparse
import ipaddress
import itertools
import json
import logging
import shutil
import sys
import re
import tempfile
import tomllib
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from sentinel_edr.config import DEFAULT_DIR
from sentinel_edr.events import AnyEvent, Connect, Dns, Exec, ProcKey
from sentinel_edr.netmap import NetMap
from sentinel_edr.pipeline import Pipeline, default_detectors
from sentinel_edr.reader import replay
from sentinel_edr.tree import ProcessTree
from tools.evaluate import stratified_splits
from tools.fit_lineage import wilson_interval, wilson_weight

logger = logging.getLogger(__name__)

NS = 10**9

# The card's candidate rule uses port 443 (HTTPS). Source: T49 card.
HTTPS_PORT = 443

# E121: these three payload types are false alarms on a benign run; local_model is inventory.
ALARM_TYPES: frozenset[str] = frozenset({"agent_detected", "taint_flow", "canary_touch"})

# Classes whose runs count as "benign machines" for false alarms (no agent was running).
# ai-no-agent runs (python calling a model, ollama) are benign for this question. Source: E121.
BENIGN_CLASSES: frozenset[str] = frozenset({"benign", "ai-no-agent"})

# Same tick step as the replay CLI (sentinel_edr/__main__.py TICK_INTERVAL_NS is a private
# constant there, so it is repeated here; 1 s is a guess that only affects window timing).
TICK_NS = 1 * NS

# E138 (advisor): the ai_tool name every candidate host gets, because a taint_flow payload
# needs an ai_tool and the vendor is the fallback for it (E70).
EXPERIMENT_VENDOR = "unknown agent (behavioural)"

# E138: the sensor's contract needs policy_version >= 1 (report.MIN_POLICY_VERSION); 0 made
# every finding get dropped in the first version of this tool.
POLICY_VERSION = 1

# Grid values: all unverified until the grid has run; chosen around the card's starting values.
GRID_N_CONN: tuple[int, ...] = (2, 3, 4, 6)
GRID_SPAN_S: tuple[float, ...] = (3.0, 5.0, 10.0, 20.0, 40.0)
GRID_N_CHILDREN: tuple[int, ...] = (1, 2, 3)
# E143 (Marios approved the rows): Rule 1 grid, 3 x 3 points. Values are the card's; unverified
# until the grid has run on the real recordings.
GRID_MIN_GAPS: tuple[int, ...] = (1, 2, 3)
GRID_GAP_S: tuple[float, ...] = (0.5, 1.0, 2.0)


@dataclass(frozen=True)
class Params:
    """Candidate-root thresholds. Starting values are guesses (unverified until the grid)."""

    n_conn: int = 3
    span_s: float = 20.0
    n_children: int = 2


@dataclass(frozen=True)
class RunResult:
    """What one recording gave after pass 1 and pass 2."""

    name: str
    cls: str
    ai_agent: str
    duration_s: float
    candidate_trees: int
    enrolled: bool
    payloads_by_type: dict[str, int]
    # The pass-2 payloads themselves (T49 fix round, E138), so tests can validate them.
    payloads: tuple[dict[str, Any], ...] = field(default=(), repr=False, compare=False)


# --- pass 1 ----------------------------------------------------------------------------------


def _is_loopback(addr: str) -> bool:
    """True for 127.0.0.0/8 and ::1 (and IPv4-mapped forms)."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return ip.is_loopback


def _scan(
    events: Iterable[AnyEvent], keep_addr: Callable[[str], bool]
) -> tuple[
    ProcessTree,
    dict[tuple[ProcKey, str], list[int]],
    list[tuple[int, ProcKey, list[ProcKey]]],
]:
    """One pass over the events, shared by both rules.

    Returns the tree, the port-443 connects ``{(process, host): [times]}`` whose address
    passes ``keep_addr``, and every Exec as ``(time, process, its ancestors)``. A host is the
    DNS name the process saw for the address (via the netmap), or the IP when it saw none.
    """
    tree = ProcessTree()
    netmap = NetMap()
    connects: dict[tuple[ProcKey, str], list[int]] = {}
    execs: list[tuple[int, ProcKey, list[ProcKey]]] = []
    for ev in events:
        node = tree.apply(ev)
        if node is None:
            continue
        if isinstance(ev, Dns):
            netmap.apply(ev, node.key)
        elif isinstance(ev, Connect):
            if ev.port != HTTPS_PORT or not ev.addr or not keep_addr(ev.addr):
                continue
            names = netmap.names_for(ev.addr, ev.ts_ns, node.key)
            # One connect counts toward every name of its address (a shared CDN IP) or the IP.
            for host in sorted(names) or [ev.addr]:
                connects.setdefault((node.key, host), []).append(ev.ts_ns)
        elif isinstance(ev, Exec):
            execs.append((ev.ts_ns, node.key, [a.key for a in tree.ancestors(node.key)]))
    return tree, connects, execs


def candidate_roots(
    events: Iterable[AnyEvent], params: Params = Params()
) -> dict[ProcKey, set[str]]:
    """Return ``{process: {host, ...}}`` for every process that matches the candidate rule.

    A "root" here is the process that makes the connects (the process enrollment would make
    a root). A host is the DNS name that process saw for the address (via the netmap); when it
    saw none, the IP itself. Child execs are Exec events of any descendant of that process.
    """
    _, connects, execs = _scan(events, lambda addr: not _is_loopback(addr))

    result: dict[ProcKey, set[str]] = {}
    for (proc, host), times in connects.items():
        if len(times) < params.n_conn:
            continue
        first, last = min(times), max(times)
        if (last - first) < params.span_s * NS:
            continue
        # Children: Execs of strict descendants inside [first, last] (the process's own exec
        # is not a child).
        children = sum(1 for t, key, anc in execs if first <= t <= last and proc in anc)
        if children >= params.n_children:
            result.setdefault(proc, set()).add(host)
    return result


# Rule 1 (E139, from the b23-brain brainstorm): thresholds set on the tune split by the
# brainstorm, never on Copilot (E128); unverified until the advisor runs them on the E135 split.
# b23-brain, set on the tune split, unverified.
@dataclass(frozen=True)
class Rule1Params:
    """Rule 1 thresholds: ``min_gaps`` pauses of >= ``gap_s`` seconds between child execs."""

    min_gaps: int = 2
    gap_s: float = 1.0


# Addresses Rule 1 does not call "external": RFC 1918 private ranges, IPv6 unique-local
# (RFC 4193), link-local (169.254/16, fe80::/10) and loopback. Written out because Python's
# ``is_private`` also covers documentation ranges (203.0.113.0/24), which the tests use as
# "external". Source: the RFCs (sure); the choice of list is the card's wording.
_NOT_EXTERNAL = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    )
)


def _is_external(addr: str) -> bool:
    """True for a public-looking address: not loopback, private or link-local."""
    if _is_loopback(addr):
        return False
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return not any(ip in net for net in _NOT_EXTERNAL if ip.version == net.version)


def rule1_candidate_roots(
    events: Iterable[AnyEvent], params: Rule1Params = Rule1Params()
) -> dict[ProcKey, set[str]]:
    """Rule 1: a process that connects externally on 443 and whose subtree thinks, then acts.

    Candidate roots are processes that make >= 1 external port-443 connect and have no
    ancestor that does too (merged upward: the top one is the root). A root qualifies when the
    exec times of all its descendants show >= ``min_gaps`` consecutive gaps >= ``gap_s``
    seconds (think -> act; a build spawns continuously and has none). Its hosts are its own
    external 443 hosts plus those of the connecting processes merged into it.
    """
    tree, connects, execs = _scan(events, _is_external)
    hosts_of: dict[ProcKey, set[str]] = {}
    for proc, host in connects:
        hosts_of.setdefault(proc, set()).add(host)

    roots: dict[ProcKey, set[str]] = {}
    for proc, hosts in hosts_of.items():
        ancestors = [a.key for a in tree.ancestors(proc)]
        top = next((a for a in reversed(ancestors) if a in hosts_of), proc)  # highest connector
        roots.setdefault(top, set()).update(hosts)

    gap_ns = params.gap_s * NS
    result: dict[ProcKey, set[str]] = {}
    for root, hosts in roots.items():
        times = sorted(t for t, _key, anc in execs if root in anc)
        gaps = sum(1 for a, b in zip(times, times[1:]) if (b - a) >= gap_ns)
        if gaps >= params.min_gaps:
            result[root] = hosts
    return result


# --- pass 2 ----------------------------------------------------------------------------------


def experiment_domains(candidates: Mapping[ProcKey, Collection[str]]) -> str:
    """TOML for the pass-2 ai_domains file: only the candidate hosts, each ``enroll = true``."""
    hosts = sorted({h for hs in candidates.values() for h in hs})
    lines = ["# T49 experiment: candidate hosts only, no vendor entries."]
    for host in hosts:
        lines.append(f"[domains.{json.dumps(host)}]")
        # E138: a vendor string is needed, or taint_flow payloads are dropped (no ai_tool).
        lines.append(f'vendor = "{EXPERIMENT_VENDOR}"')
        lines.append('source = "behavioural candidate (T49)"')
        lines.append("enroll = true")
    return "\n".join(lines) + "\n"


def _non_vendor_signals(text: str) -> str:
    """Keep only the ``[model_file.*]`` sections of ai_signals.toml (E138).

    ai_config, env_key and local_ai rules name vendors' files, variables or ports, which is
    vendor knowledge; model_file rules (.gguf, .safetensors) name no vendor. The file is cut
    by section header lines, which is enough for this file's plain layout; the result is
    parsed again to be sure it is valid TOML.
    """
    kept: list[str] = []
    keep = True  # comments before the first header are harmless
    for line in text.splitlines():
        header = re.match(r"\s*\[+\s*([A-Za-z_]+)", line)
        if header:
            keep = header.group(1) == "model_file"
        if keep:
            kept.append(line)
    out = "\n".join(kept) + "\n"
    tomllib.loads(out)
    return out


def _duration_s(meta: Mapping[str, Any], events: Sequence[AnyEvent]) -> float:
    """Run length in seconds from meta started_at/ended_at; event span if meta lacks them.

    Host-hours must be the machine's time, not the span between the first and last event
    (idle head and tail would be cut off and the rates inflated; review of T49).
    """
    try:
        start = datetime.fromisoformat(str(meta["started_at"]).replace("Z", "+00:00"))
        end = datetime.fromisoformat(str(meta["ended_at"]).replace("Z", "+00:00"))
        return (end - start).total_seconds()
    except (KeyError, ValueError):
        return (events[-1].ts_ns - events[0].ts_ns) / NS if events else 0.0


def _replay_pipeline(
    events: Sequence[AnyEvent], config_dir: Path
) -> tuple[Pipeline, list[dict[str, Any]]]:
    """Feed ``events`` through a fresh Pipeline using ``config_dir`` (same loop as __main__)."""
    pipeline = Pipeline(
        agent_id="00000000-0000-4000-8000-000000000000",
        policy_version=lambda: POLICY_VERSION,
        config_dir=config_dir,
        detectors=default_detectors(config_dir),
    )
    next_tick: int | None = None
    payloads: list[dict[str, Any]] = []
    for ev in events:
        if next_tick is None:
            next_tick = ev.ts_ns + TICK_NS
        while ev.ts_ns >= next_tick:
            payloads.extend(pipeline.tick(next_tick))
            next_tick += TICK_NS
        payloads.extend(pipeline.feed(ev))
    if events:
        payloads.extend(pipeline.tick(events[-1].ts_ns))
    return pipeline, payloads


def run_recording(
    name: str,
    meta: Mapping[str, Any],
    events: Sequence[AnyEvent],
    params: Params | Rule1Params,
    *,
    cache: dict[tuple[str, frozenset[str]], tuple[bool, dict[str, int], tuple[dict[str, Any], ...]]] | None = None,
) -> RunResult:
    """Pass 1 then pass 2 for one recording. ``cache`` skips repeated pass 2 for equal hosts."""
    if isinstance(params, Rule1Params):
        candidates = rule1_candidate_roots(events, params)
    else:
        candidates = candidate_roots(events, params)
    hosts = frozenset(h for hs in candidates.values() for h in hs)
    duration_s = _duration_s(meta, events)

    cached = cache.get((name, hosts)) if cache is not None else None
    if cached is None:
        with tempfile.TemporaryDirectory(prefix="behav-enroll-") as tmp:
            config_dir = Path(tmp)
            # Copy every real config file, then replace ai_domains.toml (no vendor entries).
            for f in DEFAULT_DIR.glob("*.toml"):
                shutil.copy(f, config_dir / f.name)
            # E138: no vendor entries from ai_signals.toml either.
            (config_dir / "ai_signals.toml").write_text(
                _non_vendor_signals((DEFAULT_DIR / "ai_signals.toml").read_text(encoding="utf-8")),
                encoding="utf-8",
            )
            (config_dir / "ai_domains.toml").write_text(
                experiment_domains(candidates), encoding="utf-8"
            )
            pipeline, payloads = _replay_pipeline(events, config_dir)
        types = Counter(p["event_type"] for p in payloads)
        cached = (pipeline.stats.enrolled_roots > 0, dict(types), tuple(payloads))
        if cache is not None:
            cache[(name, hosts)] = cached
    enrolled, types_by, kept_payloads = cached
    return RunResult(
        name=name,
        cls=str(meta.get("class", "")),
        ai_agent="copilot" if is_copilot(meta) else str(meta.get("ai_agent", "none")),
        duration_s=duration_s,
        candidate_trees=len(candidates),
        enrolled=enrolled,
        payloads_by_type=dict(types_by),
        payloads=kept_payloads,
    )


# --- splits ----------------------------------------------------------------------------------


def is_copilot(meta: Mapping[str, Any]) -> bool:
    """Copilot by ``ai_agent`` or by ``family``, the same test ``stratified_splits`` uses (E128)."""
    return meta.get("ai_agent") == "copilot" or meta.get("family") == "copilot"


def tuning_set(metas: Sequence[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Leave Copilot out of tuning (E128). Returns ``(kept, excluded_names)``."""
    kept = [dict(m) for m in metas if not is_copilot(m)]
    excluded = [str(m.get("name", "")) for m in metas if is_copilot(m)]
    return kept, excluded


def split_of(recs: Sequence["_Recording"]) -> list[str]:
    """Each recording's split from the evaluation's own ``stratified_splits`` (E135, E143).

    E135/E143: tuning must never see report-split runs. The old rule took every benign and
    ai-no-agent run as a tuning negative, so report-split families leaked into the
    report-split false-alarm number. Now the grid uses exactly the evaluation's split, which
    keeps agents (agy, Haiku odd seeds, E118/E132) and per-class benign families apart.
    Returned by position (not by name): a meta ``name`` may differ from the file stem.
    """
    return stratified_splits([r.meta for r in recs])


def tune_recordings(recs: Sequence["_Recording"]) -> list["_Recording"]:
    """Recordings whose evaluation split is ``tune``; Copilot is never among them (E128)."""
    splits = split_of(recs)
    return [r for r, sp in zip(recs, splits) if sp == "tune" and not is_copilot(r.meta)]


def is_card_positive(meta: Mapping[str, Any]) -> bool:
    """The card's original tune positives: agy, and Claude Haiku with an odd seed (E132).

    E147: these are the Rule 1 grid's tuning positives; agent-sim runs never pick a point.
    """
    if meta.get("class") != "agent":
        return False
    if meta.get("ai_agent") == "agy":
        return True
    is_haiku = meta.get("ai_agent") == "claude" and "haiku" in str(meta.get("name", ""))
    seed = meta.get("seed")
    return is_haiku and isinstance(seed, int) and not isinstance(seed, bool) and seed % 2 == 1


def is_idle(meta: Mapping[str, Any]) -> bool:
    """True for the idle.sh runs, which add host-hours with almost no activity."""
    return Path(str(meta.get("scenario") or "")).name == "idle.sh"


# --- report ----------------------------------------------------------------------------------


def _pct(x: float) -> str:
    return f"{100 * x:.0f}%"


def _detected(r: RunResult) -> bool:
    return r.payloads_by_type.get("agent_detected", 0) > 0


def _alarms(r: RunResult) -> int:
    return sum(n for t, n in r.payloads_by_type.items() if t in ALARM_TYPES)


def format_report(
    results: Sequence[RunResult], *, excluded_from_tuning: Sequence[str] = ()
) -> str:
    """The card's report lines. Copilot and benign numbers are computed from ``results``."""
    lines: list[str] = []
    copilot = [r for r in results if r.ai_agent == "copilot"]
    if copilot:
        n = len(copilot)
        enrolled = sum(r.enrolled for r in copilot)
        detected = sum(_detected(r) for r in copilot)
        lo, hi = wilson_interval(detected, n)
        lines.append(
            f"Copilot CLI, no vendor knowledge: {enrolled}/{n} enrolled, "
            f"agent_detected {detected}/{n} (95% Wilson {_pct(lo)}..{_pct(hi)})"
        )
    else:
        lines.append("Copilot CLI, no vendor knowledge: no Copilot runs")

    others = [r for r in results if r.cls == "agent" and r.ai_agent != "copilot"]
    if others:
        n = len(others)
        lines.append(
            f"other agent runs (not Copilot): {sum(r.enrolled for r in others)}/{n} enrolled, "
            f"agent_detected {sum(_detected(r) for r in others)}/{n}"
        )

    benign = [r for r in results if r.cls in BENIGN_CLASSES]
    hours = sum(r.duration_s for r in benign) / 3600.0
    if hours > 0:
        alarms = sum(_alarms(r) for r in benign)
        cands = sum(r.candidate_trees for r in benign)
        lines.append(
            f"benign: false alarms {alarms / hours:.1f} per host-hour (E121 types), "
            f"candidate trees {cands / hours:.1f} per host-hour"
        )
        lines.append(
            f"benign: {len(benign)} runs, {hours:.2f} host-hours; local_model (inventory, "
            f"not an alarm) in {sum(1 for r in benign if r.payloads_by_type.get('local_model'))} runs"
        )
    else:
        lines.append("benign: no benign runs, no rate")

    lines.append(
        "Honest limit: pass 2 enrolls every tree that talks to a candidate host, "
        "not only the candidate tree."
    )
    lines.append(
        "Limits: a candidate host with no DNS answer is an IP literal and cannot enroll in pass 2."
    )
    if excluded_from_tuning:
        lines.append(
            "Tuning: excluded from tuning (E128): " + ", ".join(excluded_from_tuning)
        )
    else:
        lines.append("Tuning: nothing excluded from tuning (E128: Copilot is never tuned on).")
    return "\n".join(lines)


# --- grid and CLI ----------------------------------------------------------------------------


@dataclass(frozen=True)
class _Recording:
    name: str
    meta: dict[str, Any]
    events: tuple[AnyEvent, ...]


def load_recordings(recordings_dir: Path) -> list[_Recording]:
    """Every non-probe recording with a meta file and an ndjson file (E46)."""
    out: list[_Recording] = []
    for meta_path in sorted(recordings_dir.glob("*.meta.json")):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if meta.get("split") == "probe" or "class" not in meta:
            continue
        stem = meta_path.name.removesuffix(".meta.json")
        nd = meta_path.with_name(f"{stem}.ndjson")
        if not nd.is_file():
            continue
        meta.setdefault("name", stem)
        out.append(_Recording(stem, meta, tuple(replay(nd))))
    return out


def run_all(recs: Sequence[_Recording], params: Params | Rule1Params, cache: dict | None = None) -> list[RunResult]:
    return [run_recording(r.name, r.meta, r.events, params, cache=cache) for r in recs]


def _score(
    tune: Sequence[_Recording], params: Params | Rule1Params, cache: dict
) -> tuple[float, int, int, int, int, float | None, float | None]:
    """``(weight, tp, pos, fp, neg, candidates/host-hour, false alarms/host-hour)`` for one point.

    Weight = Wilson weight log2(TPR_lower / FPR_upper) (the same measure as T38, E122):
    TP = tune agent runs with agent_detected, FP = tune benign runs with an E121 alarm.
    """
    results = run_all(tune, params, cache)
    pos = [r for r in results if r.cls == "agent"]
    neg = [r for r in results if r.cls in BENIGN_CLASSES]
    tp = sum(_detected(r) for r in pos)
    fp = sum(_alarms(r) > 0 for r in neg)
    hours = sum(r.duration_s for r in neg) / 3600.0
    cands = sum(r.candidate_trees for r in neg) / hours if hours > 0 else 0.0
    alarms = sum(_alarms(r) for r in neg) / hours if hours > 0 else 0.0
    # None = no benign host-hours: printed as n/a, not as a rate of 0.
    return (
        wilson_weight(tp, len(pos), fp, len(neg)),
        tp,
        len(pos),
        fp,
        len(neg),
        cands if hours > 0 else None,
        alarms if hours > 0 else None,
    )


def _rate(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.1f}"


def run_grid(recs: Sequence[_Recording]) -> tuple[Params, list[tuple[Params, float, int, int, int, int]]]:
    """Score every b23 grid point on the tune split only; return the best and all points.

    Ties keep the first point in grid order (smallest thresholds). Copilot is never read (E128).
    """
    tune = tune_recordings(recs)
    cache: dict = {}
    points: list[tuple[Params, float, int, int, int, int]] = []
    for n_conn, span_s, n_children in itertools.product(GRID_N_CONN, GRID_SPAN_S, GRID_N_CHILDREN):
        p = Params(n_conn, span_s, n_children)
        w, tp, pos, fp, neg, _, _ = _score(tune, p, cache)
        points.append((p, w, tp, pos, fp, neg))
    best = max(points, key=lambda x: x[1])  # max keeps the first of equal scores
    return best[0], points


def run_grid_rule1(
    recs: Sequence[_Recording]
) -> tuple[Rule1Params, list[tuple[Rule1Params, float, int, int, int, int, float | None, float | None]]]:
    """Score the 3 x 3 Rule 1 grid on the tune split only (E143); return the best and all points.

    Pick: highest Wilson weight; a tie goes to the stricter point, higher ``min_gaps`` and then
    higher ``gap_s`` (like the lineage grid). Copilot is never read (E128).
    E147: tuning positives are the real agents only (agy and odd-seed Haiku); the other tune
    agents (agent-sim) are left out of the score.
    """
    tune = tune_recordings(recs)
    tune = [r for r in tune if r.meta.get("class") in BENIGN_CLASSES or is_card_positive(r.meta)]
    cache: dict = {}
    points = []
    for min_gaps, gap_s in itertools.product(GRID_MIN_GAPS, GRID_GAP_S):
        p = Rule1Params(min_gaps, gap_s)
        points.append((p, *_score(tune, p, cache)))
    best = max(points, key=lambda x: (x[1], x[0].min_gaps, x[0].gap_s))
    return best[0], points


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="B23 behavioural enrollment experiment (T49)")
    ap.add_argument("--recordings", type=Path, required=True)
    ap.add_argument("--n-conn", type=int, default=Params.n_conn)
    ap.add_argument("--span-s", type=float, default=Params.span_s)
    ap.add_argument("--n-children", type=int, default=Params.n_children)
    ap.add_argument("--rule", choices=("b23", "rule1"), default="b23")
    ap.add_argument("--min-gaps", type=int, default=Rule1Params.min_gaps)
    ap.add_argument("--gap-s", type=float, default=Rule1Params.gap_s)
    ap.add_argument("--grid", action="store_true", help="tune thresholds on the tune split only")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.WARNING)

    recs = load_recordings(args.recordings)
    params: Params | Rule1Params
    if args.rule == "rule1":
        params = Rule1Params(args.min_gaps, args.gap_s)
        print(f"rule: rule1 (min_gaps={params.min_gaps}, gap_s={params.gap_s})")
    else:
        params = Params(args.n_conn, args.span_s, args.n_children)
    _, excluded = tuning_set([r.meta for r in recs])

    report_recs: Sequence[_Recording] = recs
    if args.grid and args.rule == "rule1":
        params, points1 = run_grid_rule1(recs)
        print("grid on the evaluation's tune split (E143, E135; never Copilot, E128):")
        tune_benign = [r for r in tune_recordings(recs) if r.meta.get("class") in BENIGN_CLASSES]
        h_all = sum(_duration_s(r.meta, r.events) for r in tune_benign) / 3600.0
        h_idle = sum(_duration_s(r.meta, r.events) for r in tune_benign if is_idle(r.meta)) / 3600.0
        print(
            f"  tune benign host-hours: {h_all:.2f} with idle.sh, {h_all - h_idle:.2f} without "
            f"({sum(is_idle(r.meta) for r in tune_benign)} idle runs of {len(tune_benign)})"
        )
        for p, w, tp, pos, fp, neg, cands, alarms in points1:
            print(
                f"  min_gaps={p.min_gaps} gap_s={p.gap_s:g}: weight={w:.2f} bits, "
                f"catches {tp}/{pos}, candidate trees {_rate(cands)} per host-hour, "
                f"false alarms {_rate(alarms)} per host-hour ({fp}/{neg} benign tune runs alarmed)"
            )
        print(f"chosen: min_gaps={params.min_gaps} gap_s={params.gap_s:g}")
        # E147: agent-sim runs are shown at the chosen point, never used to pick it.
        sim = [
            r
            for r in tune_recordings(recs)
            if r.meta.get("class") == "agent" and not is_card_positive(r.meta)
        ]
        if sim:
            got = sum(_detected(x) for x in run_all(sim, params))
            print(f"agent-sim and other tune agents (not used to pick): caught {got}/{len(sim)}")
        # E143: the chosen point is reported once, on the report split. Copilot runs are
        # added: they are never tuned on (E128), so reading them here is fair.
        splits = split_of(recs)
        report_recs = [r for r, sp in zip(recs, splits) if sp == "report" or is_copilot(r.meta)]
        print("report split (chosen point, plus Copilot):")
    elif args.grid:
        params, points = run_grid(recs)
        print("grid on tune split (E132 Haiku odd seeds + agy, benign/ai-no-agent; never Copilot):")
        for p, w, tp, pos, fp, neg in points:
            print(
                f"  n_conn={p.n_conn} span_s={p.span_s:g} n_children={p.n_children}: "
                f"weight={w:.2f} bits, detected {tp}/{pos}, false-alarm runs {fp}/{neg}"
            )
        print(f"chosen: {params}")

    if isinstance(params, Params):
        print(
            f"rule: b23 (n_conn={params.n_conn}, span_s={params.span_s:g}, "
            f"n_children={params.n_children})"
        )
    print(format_report(run_all(report_recs, params), excluded_from_tuning=excluded))
    return 0


if __name__ == "__main__":
    sys.exit(main())
