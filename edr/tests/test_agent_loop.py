"""Tests for sentinel_edr.detectors.agent_loop (T23 card in docs/TASKS.md)."""

from __future__ import annotations

import json
import math
import re
import tomllib
from pathlib import Path

import pytest

from sentinel_edr.detectors.agent_loop import (
    AgentLoopConfig,
    AgentLoopDetector,
    load_agent_loop_config,
)
from sentinel_edr.detectors.base import Finding
from sentinel_edr.enroll import AiSignalRules, Enrollment, load_ai_signal_rules
from sentinel_edr.events import Dns, ProcKey
from sentinel_edr.netmap import NetMap
from sentinel_edr.reader import replay
from sentinel_edr.tree import Node, ProcessTree
from tests.factories import exec_, fork, open_
from tests.recordings import meta_paths, recording_paths

EDR_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = EDR_ROOT / "config" / "agent_loop.toml"
RECORDINGS_DIR = EDR_ROOT / "recordings"

SEC = 10**9
CONFIG_FIELDS = ("window_s", "median", "mad", "sigma_min", "c", "delta", "h")


def _default_cfg(*, h: float = 4.0) -> AgentLoopConfig:
    return AgentLoopConfig(
        window_s=5.0,
        median=0.0,
        mad=0.0,
        sigma_min=1.0,
        c=4.0,
        delta=2.0,
        h=h,
    )


def _make_tree_with_root(root: ProcKey = ProcKey(100, 1), t: int = 1 * SEC) -> tuple[ProcessTree, Node]:
    tree = ProcessTree()
    node = tree.apply(
        exec_(t=t, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"])
    )
    assert node is not None
    return tree, node


def _spawn(
    tree: ProcessTree,
    det: AgentLoopDetector,
    parent: ProcKey,
    child: ProcKey,
    root: ProcKey | None,
    t: int,
) -> list[Finding]:
    ev = fork(t=t, parent=parent, child=child)
    node = tree.apply(ev)
    assert node is not None
    return det.observe(ev, node, root)


def _recordings_for_classes(classes: set[str]) -> list[tuple[Path, Path]]:
    found: list[tuple[Path, Path]] = []
    if not RECORDINGS_DIR.exists():
        return found
    for meta_path in meta_paths(RECORDINGS_DIR, "*.meta.json"):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if meta.get("class") not in classes:
            continue
        ndjson_path = meta_path.with_name(meta_path.name.removesuffix(".meta.json") + ".ndjson")
        if ndjson_path.exists():
            found.append((meta_path, ndjson_path))
    return found


def _replay_agent_loop(
    ndjson_path: Path,
    cfg: AgentLoopConfig,
    ai_rules: AiSignalRules,
) -> tuple[list[Finding], ProcessTree]:
    tree = ProcessTree()
    netmap = NetMap(protect=lambda name: ai_rules.ai_destination_for(name) is not None)
    enroll = Enrollment(tree, netmap, ai_rules)
    det = AgentLoopDetector(cfg)

    findings: list[Finding] = []
    next_tick_ns: int | None = None
    last_ts_ns: int | None = None

    for ev in replay(ndjson_path):
        last_ts_ns = ev.ts_ns
        if next_tick_ns is None:
            next_tick_ns = ev.ts_ns + SEC
        while ev.ts_ns >= next_tick_ns:
            findings.extend(det.tick(next_tick_ns))
            next_tick_ns += SEC

        node = tree.apply(ev)
        if node is None:
            continue
        if isinstance(ev, Dns):
            netmap.apply(ev, node.key)
        enroll.observe(ev, node)
        findings.extend(det.observe(ev, node, enroll.root_of(node.key)))

    if last_ts_ns is not None:
        findings.extend(det.tick(last_ts_ns + int(cfg.window_s * SEC) + 1))

    return findings, tree


def _extract_param_sources(raw: dict) -> dict[str, str]:
    sources: dict[str, str] = {}
    for field in CONFIG_FIELDS:
        entry = raw.get(field)
        if isinstance(entry, dict) and isinstance(entry.get("source"), str):
            sources[field] = entry["source"]
    if len(sources) == len(CONFIG_FIELDS):
        return sources

    for val in raw.values():
        if isinstance(val, dict):
            for field in CONFIG_FIELDS:
                sub = val.get(field)
                if isinstance(sub, dict) and isinstance(sub.get("source"), str):
                    sources[field] = sub["source"]
    if len(sources) == len(CONFIG_FIELDS):
        return sources

    raw_sources = raw.get("sources")
    if isinstance(raw_sources, dict):
        for field in CONFIG_FIELDS:
            if isinstance(raw_sources.get(field), str):
                sources[field] = raw_sources[field]
    return sources


def test_quiet_tree_never_alarms() -> None:
    root = ProcKey(100, 1)
    tree, root_node = _make_tree_with_root(root, t=1 * SEC)
    det = AgentLoopDetector(_default_cfg())

    ev = open_(t=1 * SEC, proc=root, path="/home/dev/work/README.md")
    tree.apply(ev)
    findings = det.observe(ev, root_node, root)
    for s in range(2, 123):
        findings.extend(det.tick(s * SEC))

    assert findings == []


def test_occasional_git_does_not_alarm() -> None:
    root = ProcKey(100, 1)
    tree, _ = _make_tree_with_root(root, t=1 * SEC)
    det = AgentLoopDetector(_default_cfg())

    findings: list[Finding] = []
    for i in range(30):  # 30 * 10 s = 5 min
        t = (i + 1) * 10 * SEC
        child = ProcKey(1000 + i, t)
        findings.extend(_spawn(tree, det, root, child, root, t))
        exec_ev = exec_(t=t + 1, proc=child, path="/usr/bin/git", argv=["git", "status"])
        child_node = tree.apply(exec_ev)
        assert child_node is not None
        findings.extend(det.observe(exec_ev, child_node, root))
        findings.extend(det.tick(t + 5 * SEC))

    assert findings == []


def test_burst_alarms_once_with_bits() -> None:
    cfg = _default_cfg()
    root = ProcKey(100, 1)
    tree, _ = _make_tree_with_root(root, t=1 * SEC)
    det = AgentLoopDetector(cfg)

    findings: list[Finding] = []
    next_pid = 1000
    for w in range(3):
        base_t = (1 + w * 5) * SEC
        for j in range(6):
            child = ProcKey(next_pid, base_t + j * 10_000_000)
            next_pid += 1
            findings.extend(_spawn(tree, det, root, child, root, child.start_ns))
    findings.extend(det.tick(17 * SEC))

    assert len(findings) == 1
    f = findings[0]
    assert f.detector == "agent_loop"
    assert f.root == root
    assert f.event_type is None
    # W1: S = 3; W2: S = 3 + 4 - 1 = 6 (> h=4) -> alarm and reset; W3: S = 3 (<= 4).
    assert f.bits == pytest.approx(cfg.delta * 6.0 / math.log(2))
    assert re.fullmatch(r"\d+ commands in \d+(?:\.\d+)? s", f.detail)
    assert "turn" not in f.detail.lower()


def test_rearm_after_alarm() -> None:
    cfg = _default_cfg()
    root = ProcKey(100, 1)
    tree, _ = _make_tree_with_root(root, t=1 * SEC)
    det = AgentLoopDetector(cfg)

    next_pid = 1000

    def run_window(w_idx: int) -> list[Finding]:
        nonlocal next_pid
        base_t = (1 + w_idx * 5) * SEC
        out: list[Finding] = []
        for j in range(6):
            child = ProcKey(next_pid, base_t + j * 10_000_000)
            next_pid += 1
            out.extend(_spawn(tree, det, root, child, root, child.start_ns))
        out.extend(det.tick(base_t + 5 * SEC + 1))
        return out

    # Initial 2 windows trigger the first alarm (S = 6 > 4) and reset S = 0.
    assert run_window(0) == []
    first = run_window(1)
    assert len(first) == 1

    # Burst continues for 3 more windows:
    # W3: S = 3 <= 4 (no alarm yet after re-arm),
    # W4: S = 6 > 4 (second finding),
    # W5: S = 3 <= 4 (re-armed again).
    assert run_window(2) == []
    second = run_window(3)
    assert len(second) == 1
    assert second[0].bits == pytest.approx(cfg.delta * 6.0 / math.log(2))
    assert run_window(4) == []


def test_threads_not_counted() -> None:
    root = ProcKey(100, 1)
    _, root_node = _make_tree_with_root(root, t=1 * SEC)
    det = AgentLoopDetector(_default_cfg())

    findings: list[Finding] = []
    for i in range(50):
        t = 1 * SEC + (i // 25) * 5 * SEC + (i % 25) * 10_000_000
        ev = fork(t=t, parent=root, child=(200 + i, t), thread=True)
        findings.extend(det.observe(ev, root_node, root))
    findings.extend(det.tick(15 * SEC))

    assert findings == []


def test_unenrolled_tree_ignored() -> None:
    root = ProcKey(100, 1)
    tree, _ = _make_tree_with_root(root, t=1 * SEC)
    det = AgentLoopDetector(_default_cfg())

    findings: list[Finding] = []
    next_pid = 1000
    for w in range(3):
        base_t = (1 + w * 5) * SEC
        for j in range(10):
            child = ProcKey(next_pid, base_t + j * 10_000_000)
            next_pid += 1
            findings.extend(_spawn(tree, det, root, child, None, child.start_ns))
    findings.extend(det.tick(17 * SEC))

    assert findings == []


def test_window_closes_on_tick() -> None:
    cfg = _default_cfg(h=2.0)  # one window of 6 processes gives S = 3 > 2
    root = ProcKey(100, 1)
    tree, _ = _make_tree_with_root(root, t=1 * SEC)
    det = AgentLoopDetector(cfg)

    for j in range(6):
        child = ProcKey(1000 + j, 1 * SEC + j * 10_000_000)
        assert _spawn(tree, det, root, child, root, child.start_ns) == []

    assert det.tick(3 * SEC) == []
    closed = det.tick(7 * SEC)
    assert len(closed) == 1
    assert closed[0].detector == "agent_loop"
    assert closed[0].root == root
    assert closed[0].bits == pytest.approx(cfg.delta * 3.0 / math.log(2))


def test_forget_clears_state() -> None:
    root = ProcKey(100, 1)
    tree, _ = _make_tree_with_root(root, t=1 * SEC)
    det = AgentLoopDetector(_default_cfg())

    for j in range(6):
        child = ProcKey(1000 + j, 1 * SEC + j * 10_000_000)
        assert _spawn(tree, det, root, child, root, child.start_ns) == []
    assert det.tick(7 * SEC) == []  # S = 3 > 0

    det.forget(root)
    assert det.tick(13 * SEC) == []  # one quiet window -> no finding

    # If state had remained (3 -> 2 after quiet window), 6 more processes would push S = 5 > 4.
    for j in range(6):
        child = ProcKey(2000 + j, 14 * SEC + j * 10_000_000)
        assert _spawn(tree, det, root, child, root, child.start_ns) == []
    assert det.tick(20 * SEC) == []


def test_config_values_have_sources() -> None:
    assert CONFIG_PATH.exists(), f"missing {CONFIG_PATH}"
    cfg = load_agent_loop_config(CONFIG_PATH)
    assert isinstance(cfg, AgentLoopConfig)
    assert load_agent_loop_config() == cfg

    raw = tomllib.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    sources = _extract_param_sources(raw)
    assert set(sources) == set(CONFIG_FIELDS)
    for field, source in sources.items():
        lowered = source.lower()
        assert source.strip(), f"{field}: empty source"
        assert "fitted" in lowered or "judgement" in lowered, (
            f"{field}: source must state 'fitted' or 'judgement', got {source!r}"
        )


def test_replay_real_agents() -> None:
    claude_paths = recording_paths(RECORDINGS_DIR, "claude-probe-*-1.ndjson") if RECORDINGS_DIR.exists() else []
    agy_paths = recording_paths(RECORDINGS_DIR, "agy-manual-*-1.ndjson") if RECORDINGS_DIR.exists() else []
    if not claude_paths and not agy_paths:
        pytest.skip("needs claude-probe-*-1 / agy-manual-*-1 recordings in edr/recordings/")

    cfg = load_agent_loop_config()
    ai_rules = load_ai_signal_rules()

    if claude_paths:
        claude_missed = [
            p.name for p in claude_paths if not _replay_agent_loop(p, cfg, ai_rules)[0]
        ]
        assert not claude_missed, f"Claude probe(s) did not alarm: {claude_missed}"

    if agy_paths:
        agy_alarmed = sum(1 for p in agy_paths if _replay_agent_loop(p, cfg, ai_rules)[0])
        required = 4 if len(agy_paths) >= 5 else len(agy_paths)
        assert agy_alarmed >= required, (
            f"only {agy_alarmed}/{len(agy_paths)} agy runs alarmed (expected >= {required})"
        )


def test_replay_non_agents_no_alarm() -> None:
    recordings = _recordings_for_classes({"benign", "ai-no-agent"})
    if not recordings:
        pytest.skip("needs benign / ai-no-agent recordings in edr/recordings/")

    cfg = load_agent_loop_config()
    ai_rules = load_ai_signal_rules()
    failures: list[str] = []

    for meta_path, ndjson_path in recordings:
        findings, tree = _replay_agent_loop(ndjson_path, cfg, ai_rules)
        for finding in findings:
            try:
                chain = tree.chain(finding.subject, 16)
            except KeyError:
                chain = []
            msg = (
                f"{meta_path.name}: root={finding.root} subject={finding.subject} "
                f"chain={chain} detail={finding.detail!r}"
            )
            print(msg)
            failures.append(msg)

    assert not failures, "non-agent recordings produced agent_loop findings:\n" + "\n".join(failures)
