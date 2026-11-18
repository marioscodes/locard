"""Tests for sentinel_edr.detectors.lineage and tools.fit_lineage (T38 card in docs/TASKS.md)."""

from __future__ import annotations

import dataclasses
import json
import logging
import math
import os
import re
import subprocess
import sys
import tomllib
import warnings
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sentinel_edr.config import config_path
from sentinel_edr.detectors.base import Finding
from sentinel_edr.detectors.lineage import (
    LineageConfig,
    LineageDetector,
    LineageModel,
    load_lineage_config,
)
from sentinel_edr.events import AnyEvent, Connect, Dns, Exec, Exit, FileOpen, Fork, ProcKey
from sentinel_edr.tree import Node, ProcessTree
from tests.factories import connect, dns_answer, exec_, fork
from tools.fit_lineage import (
    fit_lineage,
    leave_one_scenario_out,
    main,
    wilson_interval,
    wilson_weight,
)

SEC = 10**9
BASE_TS = 1_700_000_000 * SEC


def _default_cfg(
    *,
    tau: float = 3.0,
    min_edges: int = 3,
    weight: float = 2.0,
) -> LineageConfig:
    # Fix round 2: alpha and vocab_cap are no longer config keys (advisor, card row test_config_has_only_detector_keys)
    return LineageConfig(
        tau=tau,
        min_edges=min_edges,
        weight=weight,
    )


def _default_model(*, alpha: float = 5.0, extra_vocab: set[str] | None = None) -> LineageModel:
    # With 7 vocab items + implicit "other" (|outcomes| = 8), normal edges
    # ("node:claude", "shell") and ("shell", "git") have ~0.12 bits while unseen
    # edges have > 6 bits (above tau=3.0).
    vocab = frozenset(
        {"node:claude", "shell", "git", "grep", "sed", "awk", "curl"}
        | (extra_vocab or set())
    )
    n0 = {
        ("node:claude", "shell"): 10,
        ("shell", "git"): 10,
    }
    n1 = {
        ("node:claude", "shell"): 20,
        ("shell", "git"): 20,
    }
    return LineageModel(vocab=vocab, n1=n1, n0=n0, alpha=alpha)


def _make_tree_with_root(
    root: ProcKey = ProcKey(100, 1),
    t: int = 1 * SEC,
) -> tuple[ProcessTree, Node]:
    tree = ProcessTree()
    node = tree.apply(
        exec_(t=t, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"])
    )
    assert node is not None
    return tree, node


def _spawn_exec(
    tree: ProcessTree,
    det: LineageDetector,
    parent: ProcKey,
    child: ProcKey,
    root: ProcKey | None,
    t: int,
    *,
    path: str,
    argv: list[str] | None = None,
) -> list[Finding]:
    fork_ev = fork(t=t, parent=parent, child=child)
    fork_node = tree.apply(fork_ev)
    assert fork_node is not None
    findings = det.observe(fork_ev, fork_node, root)

    exec_ev = exec_(t=t + 1, proc=child, path=path, argv=argv)
    exec_node = tree.apply(exec_ev)
    assert exec_node is not None
    findings.extend(det.observe(exec_ev, exec_node, root))
    return findings


def _ns_to_iso(ns: int) -> str:
    secs, rem = divmod(ns, SEC)
    dt = datetime.fromtimestamp(secs, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{rem:09d}Z"


def _to_tracee_line(ev: AnyEvent) -> str:
    raw: dict[str, object] = {
        "timestamp": ev.ts_ns,
        "processId": ev.pid,
        "threadId": ev.tid,
        "parentProcessId": ev.ppid,
        "hostProcessId": ev.pid,
        "hostThreadId": ev.tid,
        "hostParentProcessId": ev.ppid,
        "userId": ev.uid,
        "processName": ev.comm,
        "containerId": ev.container_id,
        "threadStartTime": ev.thread_start_ns,
        "processEntityId": ev.entity_id,
        "parentEntityId": ev.parent_entity_id,
    }
    if isinstance(ev, Fork):
        event_name = "sched_process_fork"
        args: dict[str, object] = {
            "parent_pid": ev.parent_pid,
            "parent_tid": ev.parent_tid,
            "parent_start_time": _ns_to_iso(ev.parent_start_ns),
            "child_pid": ev.child_pid,
            "child_tid": ev.child_tid,
            "start_time": _ns_to_iso(ev.child_start_ns),
        }
    elif isinstance(ev, Exec):
        event_name = "sched_process_exec"
        args = {
            "pathname": ev.pathname,
            "argv": list(ev.argv),
            "interpreter_pathname": ev.interpreter,
            "pwd": ev.cwd,
            "dev": ev.dev,
            "inode": ev.inode,
            "ctime": ev.ctime,
            "sha256": ev.sha256,
        }
    elif isinstance(ev, Exit):
        event_name = "sched_process_exit"
        args = {
            "exit_code": ev.exit_code,
            "signal_code": ev.signal,
            "process_group_exit": ev.process_exit,
        }
    elif isinstance(ev, FileOpen):
        event_name = "security_file_open"
        args = {
            "pathname": ev.pathname,
            "flags": ev.flags,
            "dev": ev.dev,
            "inode": ev.inode,
        }
    elif isinstance(ev, Connect):
        event_name = "security_socket_connect"
        if ev.family == "AF_UNIX":
            remote_addr = {"sa_family": ev.family, "sun_path": ev.unix_path}
        elif ev.family == "AF_INET6":
            remote_addr = {"sa_family": ev.family, "sin6_addr": ev.addr, "sin6_port": str(ev.port)}
        else:
            remote_addr = {"sa_family": ev.family, "sin_addr": ev.addr, "sin_port": str(ev.port)}
        args = {"sockfd": 3, "type": "SOCK_STREAM", "remote_addr": remote_addr}
    elif isinstance(ev, Dns):
        event_name = "net_packet_dns"
        args = {
            "proto_dns": {
                "QR": 1 if ev.is_response else 0,
                "questions": [{"name": q, "type": "A"} for q in ev.questions],
                "answers": [
                    {
                        "name": a.name,
                        "type": a.type,
                        "IP": a.value if a.type in ("A", "AAAA") else "",
                        "CNAME": a.value if a.type == "CNAME" else "",
                    }
                    for a in ev.answers
                ],
            }
        }
    else:
        raise TypeError(f"unsupported event type: {type(ev)!r}")

    raw["eventName"] = event_name
    raw["args"] = [{"name": k, "type": "x", "value": v} for k, v in args.items()]
    return json.dumps(raw)


def _write_recording(
    directory: Path,
    name: str,
    *,
    cls: str,
    family: str,
    scenario: str,
    events: list[AnyEvent],
    seed: int = 1,
    ai_agent: str = "none",
) -> None:
    meta = {
        "name": name,
        "driver": "script",
        "class": cls,
        "family": family,
        "scenario": scenario,
        "user": "agent" if cls == "agent" else "dev",
        "net": "restricted",
        "ai_agent": ai_agent,
        "exfil": "none",
        "seed": seed,
        "run_id": f"run-{name}",
        "outcome": "ok",
    }
    (directory / f"{name}.meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    (directory / f"{name}.ndjson").write_text(
        "\n".join(_to_tracee_line(ev) for ev in events) + "\n",
        encoding="utf-8",
    )


def _enrolled_python_events(
    base_pid: int,
    base_ts: int,
    children: list[str],
    *,
    script_name: str = "app.py",
) -> list[AnyEvent]:
    root = ProcKey(base_pid, base_ts)
    events: list[AnyEvent] = [
        exec_(t=base_ts, proc=root, path="/usr/bin/python3", argv=["python3", script_name]),
        dns_answer(base_ts + 100, root, "api.openai.com", "127.10.0.1"),
        connect(base_ts + 200, root, "127.10.0.1", 443),
    ]
    for idx, child_path in enumerate(children):
        t = base_ts + (idx + 1) * SEC
        child = ProcKey(base_pid + 1 + idx, t)
        events.append(fork(t=t, parent=root, child=child))
        events.append(exec_(t=t + 1, proc=child, path=child_path))
    return events


# --- Detector behaviour (Detector protocol: observe, tick, forget, Finding) ---


def test_shells_collapse_to_one_identity() -> None:
    cfg = _default_cfg()

    # Child side: when node:claude -> shell is surprising, spawning bash, sh, dash, zsh
    # counts as a single distinct edge (< min_edges=3), so it must not alarm.
    child_model = LineageModel(
        vocab=frozenset({"node:claude", "shell", "git"}),
        n1={("node:claude", "git"): 20},
        n0={("node:claude", "git"): 10},
        alpha=5.0,
    )
    root_a = ProcKey(100, 1)
    tree_a, _ = _make_tree_with_root(root_a, t=1 * SEC)
    det_a = LineageDetector(cfg, child_model)
    for idx, shell_path in enumerate(("/bin/bash", "/bin/sh", "/bin/dash", "/bin/zsh")):
        shell_key = ProcKey(200 + idx, (2 + idx) * SEC)
        assert (
            _spawn_exec(
                tree_a,
                det_a,
                root_a,
                shell_key,
                root_a,
                shell_key.start_ns,
                path=shell_path,
                argv=[shell_path.rsplit("/", 1)[-1], "-c", "true"],
            )
            == []
        )
    assert det_a.tick(10 * SEC) == []

    # Parent side: children spawned by bash, sh, dash, zsh all carry parent "shell"
    # in the finding detail, and zsh -> grep deduplicates against bash -> grep.
    root_b = ProcKey(300, 1)
    tree_b, _ = _make_tree_with_root(root_b, t=1 * SEC)
    det_b = LineageDetector(cfg, _default_model())
    shells = [
        ("/bin/bash", "bash", "/usr/bin/grep"),
        ("/bin/sh", "sh", "/usr/bin/sed"),
        ("/bin/dash", "dash", "/usr/bin/awk"),
        ("/bin/zsh", "zsh", "/usr/bin/grep"),
    ]
    findings: list[Finding] = []
    for idx, (sh_path, sh_name, tool_path) in enumerate(shells):
        sh_key = ProcKey(400 + idx * 10, (2 + idx) * SEC)
        findings.extend(
            _spawn_exec(
                tree_b,
                det_b,
                root_b,
                sh_key,
                root_b,
                sh_key.start_ns,
                path=sh_path,
                argv=[sh_name, "-c", "true"],
            )
        )
        tool_key = ProcKey(401 + idx * 10, (2 + idx) * SEC + 100_000)
        findings.extend(
            _spawn_exec(
                tree_b,
                det_b,
                sh_key,
                tool_key,
                root_b,
                tool_key.start_ns,
                path=tool_path,
            )
        )

    assert len(findings) == 1
    detail = findings[0].detail
    assert "shell→grep" in detail
    assert "shell→sed" in detail
    assert "shell→awk" in detail
    assert re.search(r"\b(bash|sh|dash|zsh)\b", detail) is None


def test_edge_counted_once_per_tree() -> None:
    cfg = _default_cfg()
    det = LineageDetector(cfg, _default_model())
    root = ProcKey(100, 1)
    tree, _ = _make_tree_with_root(root, t=1 * SEC)

    shell = ProcKey(200, 2 * SEC)
    assert (
        _spawn_exec(
            tree,
            det,
            root,
            shell,
            root,
            2 * SEC,
            path="/bin/bash",
            argv=["bash", "-c", "true"],
        )
        == []
    )

    for idx in range(50):
        t = 3 * SEC + idx * 1_000_000
        child = ProcKey(1000 + idx, t)
        assert _spawn_exec(tree, det, shell, child, root, t, path="/usr/bin/grep") == []

    # One edge (shell->grep) so far; adding sed makes 2 (still below 3), awk triggers 3.
    sed_key = ProcKey(2000, 10 * SEC)
    assert _spawn_exec(tree, det, shell, sed_key, root, 10 * SEC, path="/usr/bin/sed") == []
    awk_key = ProcKey(2001, 11 * SEC)
    findings = _spawn_exec(tree, det, shell, awk_key, root, 11 * SEC, path="/usr/bin/awk")
    assert len(findings) == 1
    assert findings[0].detail.count("shell→grep") == 1


def test_two_surprising_edges_do_not_alarm() -> None:
    cfg = _default_cfg(min_edges=3)
    det = LineageDetector(cfg, _default_model())
    root = ProcKey(100, 1)
    tree, _ = _make_tree_with_root(root, t=1 * SEC)

    shell = ProcKey(200, 2 * SEC)
    assert (
        _spawn_exec(
            tree,
            det,
            root,
            shell,
            root,
            2 * SEC,
            path="/bin/bash",
            argv=["bash", "-c", "true"],
        )
        == []
    )
    # Normal edge (git) plus 2 surprising edges (grep, sed) must not alarm.
    assert _spawn_exec(tree, det, shell, ProcKey(201, 3 * SEC), root, 3 * SEC, path="/usr/bin/git") == []
    assert _spawn_exec(tree, det, shell, ProcKey(202, 4 * SEC), root, 4 * SEC, path="/usr/bin/grep") == []
    assert _spawn_exec(tree, det, shell, ProcKey(203, 5 * SEC), root, 5 * SEC, path="/usr/bin/sed") == []
    assert det.tick(60 * SEC) == []


def test_three_surprising_edges_alarm_once() -> None:
    cfg = _default_cfg(min_edges=3, weight=1.75)
    det = LineageDetector(cfg, _default_model())
    root = ProcKey(100, 1)
    tree, _ = _make_tree_with_root(root, t=1 * SEC)

    shell = ProcKey(200, 2 * SEC)
    assert (
        _spawn_exec(
            tree,
            det,
            root,
            shell,
            root,
            2 * SEC,
            path="/bin/bash",
            argv=["bash", "-c", "true"],
        )
        == []
    )
    assert _spawn_exec(tree, det, shell, ProcKey(201, 3 * SEC), root, 3 * SEC, path="/usr/bin/grep") == []
    assert _spawn_exec(tree, det, shell, ProcKey(202, 4 * SEC), root, 4 * SEC, path="/usr/bin/sed") == []

    third = _spawn_exec(tree, det, shell, ProcKey(203, 5 * SEC), root, 5 * SEC, path="/usr/bin/awk")
    assert len(third) == 1
    f = third[0]
    assert f.detector == "lineage"
    assert f.root == root
    assert f.subject == root
    assert f.event_type is None
    assert f.bits == pytest.approx(cfg.weight)

    fourth = _spawn_exec(tree, det, shell, ProcKey(204, 6 * SEC), root, 6 * SEC, path="/usr/bin/curl")
    assert fourth == []
    assert det.tick(60 * SEC) == []


def test_detail_names_edges_not_paths() -> None:
    cfg = _default_cfg(min_edges=3)
    model = _default_model(extra_vocab={"python3:helper"})
    det = LineageDetector(cfg, model)
    root = ProcKey(100, 1)
    tree, _ = _make_tree_with_root(root, t=1 * SEC)

    shell = ProcKey(200, 2 * SEC)
    _spawn_exec(
        tree,
        det,
        root,
        shell,
        root,
        2 * SEC,
        path="/bin/bash",
        argv=["bash", "-c", "true"],
    )
    _spawn_exec(tree, det, shell, ProcKey(201, 3 * SEC), root, 3 * SEC, path="/usr/bin/grep")
    _spawn_exec(tree, det, shell, ProcKey(202, 4 * SEC), root, 4 * SEC, path="/usr/bin/sed")
    findings = _spawn_exec(
        tree,
        det,
        shell,
        ProcKey(203, 5 * SEC),
        root,
        5 * SEC,
        path="/usr/bin/python3",
        argv=["python3", "/home/dev/scripts/helper.py"],
    )

    assert len(findings) == 1
    detail = findings[0].detail
    assert len(detail) <= 120
    assert "/" not in detail
    assert "shell→grep" in detail
    assert "shell→sed" in detail
    assert "shell→python3:helper" in detail

    # Long edge names still stay within the 120-char contract limit.
    long_names = [f"longtool_{tag}_" + "x" * 35 for tag in ("a", "b", "c")]
    long_det = LineageDetector(cfg, _default_model(extra_vocab=set(long_names)))
    root2 = ProcKey(300, 1)
    tree2, _ = _make_tree_with_root(root2, t=1 * SEC)
    shell2 = ProcKey(400, 2 * SEC)
    _spawn_exec(tree2, long_det, root2, shell2, root2, 2 * SEC, path="/bin/bash", argv=["bash", "-c", "true"])
    long_findings: list[Finding] = []
    for idx, name in enumerate(long_names):
        long_findings.extend(
            _spawn_exec(
                tree2,
                long_det,
                shell2,
                ProcKey(401 + idx, (3 + idx) * SEC),
                root2,
                (3 + idx) * SEC,
                path=f"/opt/tools/{name}",
            )
        )
    assert len(long_findings) == 1
    assert len(long_findings[0].detail) <= 120
    assert "/" not in long_findings[0].detail


def test_untracked_trees_are_ignored() -> None:
    cfg = _default_cfg(min_edges=3)
    det = LineageDetector(cfg, _default_model(extra_vocab={"jq", "rg"}))
    root = ProcKey(100, 1)
    tree, _ = _make_tree_with_root(root, t=1 * SEC)

    shell = ProcKey(200, 2 * SEC)
    assert (
        _spawn_exec(
            tree,
            det,
            root,
            shell,
            None,
            2 * SEC,
            path="/bin/bash",
            argv=["bash", "-c", "true"],
        )
        == []
    )
    for idx, tool in enumerate(("grep", "sed", "awk", "curl")):
        child = ProcKey(201 + idx, (3 + idx) * SEC)
        assert _spawn_exec(tree, det, shell, child, None, child.start_ns, path=f"/usr/bin/{tool}") == []

    # Later spawns under root=root still start from 0 (prior root=None spawns kept no state).
    assert _spawn_exec(tree, det, shell, ProcKey(301, 10 * SEC), root, 10 * SEC, path="/usr/bin/jq") == []
    assert _spawn_exec(tree, det, shell, ProcKey(302, 11 * SEC), root, 11 * SEC, path="/usr/bin/rg") == []
    assert det.tick(20 * SEC) == []


def test_forget_drops_root() -> None:
    cfg = _default_cfg(min_edges=3)
    det = LineageDetector(cfg, _default_model(extra_vocab={"jq"}))
    root = ProcKey(100, 1)
    tree, _ = _make_tree_with_root(root, t=1 * SEC)

    shell = ProcKey(200, 2 * SEC)
    assert (
        _spawn_exec(
            tree,
            det,
            root,
            shell,
            root,
            2 * SEC,
            path="/bin/bash",
            argv=["bash", "-c", "true"],
        )
        == []
    )
    assert _spawn_exec(tree, det, shell, ProcKey(201, 3 * SEC), root, 3 * SEC, path="/usr/bin/grep") == []
    assert _spawn_exec(tree, det, shell, ProcKey(202, 4 * SEC), root, 4 * SEC, path="/usr/bin/sed") == []

    det.forget(root)

    # Next two surprising edges must not alarm because state was reset to zero.
    assert _spawn_exec(tree, det, shell, ProcKey(203, 5 * SEC), root, 5 * SEC, path="/usr/bin/awk") == []
    assert _spawn_exec(tree, det, shell, ProcKey(204, 6 * SEC), root, 6 * SEC, path="/usr/bin/curl") == []

    # The third edge after forget triggers a fresh alarm.
    findings = _spawn_exec(tree, det, shell, ProcKey(205, 7 * SEC), root, 7 * SEC, path="/usr/bin/jq")
    assert len(findings) == 1


# --- Model probability and bits formulas ---


def test_prior_blend_formula() -> None:
    # vocab = {"p", "c", "d"} + implicit "other" -> |outcomes| = 4.
    # n0(p, d) = 6, n0(p, c) = 0 -> Laplace-smoothed P0(c | p) = (0 + 1) / (6 + 4) = 0.1.
    # n1(p, c) = 2, n1(p, d) = 2 -> n1(p) = 4; with alpha = 5: P1 = (2 + 5 * 0.1) / (4 + 5) = 2.5 / 9.
    model = LineageModel(
        vocab=frozenset({"p", "c", "d"}),
        n1={("p", "c"): 2, ("p", "d"): 2},
        n0={("p", "d"): 6},
        alpha=5.0,
    )
    assert model.edge_prob("p", "c") == pytest.approx((2 + 0.5) / 9)


def test_unseen_parent_backs_off_to_p0_then_unigram() -> None:
    # vocab = {"p_n0", "p_other", "p_unseen", "c"} + implicit "other" -> |outcomes| = 5.
    # n1 is empty: neither p_n0 nor p_unseen has been seen with an AI ancestor.
    # n0 has p_n0 -> c (4), p_n0 -> other (1) [n0(p_n0)=5] and p_other -> other (5) [total n0=10].
    # P0(c | p_n0) = (4 + 1) / (5 + 5) = 0.5; unigram P(c) = (4 + 1) / (10 + 5) = 1 / 3.
    model = LineageModel(
        vocab=frozenset({"p_n0", "p_other", "p_unseen", "c"}),
        n1={},
        n0={("p_n0", "c"): 4, ("p_n0", "other"): 1, ("p_other", "other"): 5},
        alpha=5.0,
    )
    assert model.edge_prob("p_n0", "c") == pytest.approx((4 + 1) / (5 + 5))
    assert model.edge_prob("p_unseen", "c") == pytest.approx((4 + 1) / (10 + 5))


def test_bits_are_minus_log2_probability() -> None:
    # vocab = {"p", "c", "d"} + implicit "other" -> |outcomes| = 4.
    # n0(p, d) = 1 -> P0(c | p) = (0 + 1) / (1 + 4) = 0.2.
    # n1(p, c) = 1, n1(p, d) = 2 -> n1(p) = 3; P1(c | p) = (1 + 5 * 0.2) / (3 + 5) = 2 / 8 = 0.25.
    model = LineageModel(
        vocab=frozenset({"p", "c", "d"}),
        n1={("p", "c"): 1, ("p", "d"): 2},
        n0={("p", "d"): 1},
        alpha=5.0,
    )
    assert model.edge_prob("p", "c") == pytest.approx(0.25)
    assert model.edge_bits("p", "c") == pytest.approx(-math.log2(0.25))


# --- Fitting, Wilson weight, and leave-one-scenario-out (tools.fit_lineage) ---


def test_fit_ignores_agent_recordings(tmp_path: Path) -> None:
    for idx in (1, 2):
        sh_key = ProcKey(100 + idx * 10, BASE_TS)
        git_key = ProcKey(101 + idx * 10, BASE_TS + SEC)
        _write_recording(
            tmp_path,
            f"benign-s{idx}",
            cls="benign",
            family="shell",
            scenario=f"benign/shell/s{idx}.sh",
            events=[
                exec_(t=BASE_TS, proc=sh_key, path="/bin/bash", argv=["bash", "-c", "true"]),
                fork(t=BASE_TS + SEC, parent=sh_key, child=git_key),
                exec_(t=BASE_TS + SEC + 1, proc=git_key, path="/usr/bin/git"),
            ],
            seed=idx,
        )

    for idx in (1, 2):
        _write_recording(
            tmp_path,
            f"ai-no-agent-s{idx}",
            cls="ai-no-agent",
            family=f"helper{idx}",
            scenario=f"ai-no-agent/helper/s{idx}.sh",
            events=_enrolled_python_events(
                200 + idx * 10,
                BASE_TS,
                ["/usr/bin/git"],
                script_name="helper.py",
            ),
            seed=idx,
        )

    for idx in (1, 2):
        agent_root = ProcKey(300 + idx * 10, BASE_TS)
        agent_events: list[AnyEvent] = [
            exec_(
                t=BASE_TS,
                proc=agent_root,
                path="/usr/bin/node",
                argv=["node", "/usr/local/bin/claude"],
            ),
            dns_answer(BASE_TS + 100, agent_root, "api.anthropic.com", "127.10.0.2"),
            connect(BASE_TS + 200, agent_root, "127.10.0.2", 443),
        ]
        for j in range(3):
            t = BASE_TS + (j + 1) * SEC
            child = ProcKey(301 + idx * 10 + j, t)
            agent_events.append(fork(t=t, parent=agent_root, child=child))
            agent_events.append(exec_(t=t + 1, proc=child, path="/usr/bin/eviltool"))
        _write_recording(
            tmp_path,
            f"agent-s{idx}",
            cls="agent",
            family="agent-sim-coding",
            scenario=f"agent/agent-sim/coding{idx}.sh",
            events=agent_events,
            seed=idx,
            ai_agent="agent-sim",
        )

    model, _tau = fit_lineage(tmp_path)
    assert "eviltool" not in model.vocab
    assert "node:claude" not in model.vocab
    assert model.n1 == {("python3:helper", "git"): 2}
    assert model.n0 == {("shell", "git"): 2}


def test_fit_vocabulary_cap_and_other(tmp_path: Path) -> None:
    tools = [f"/usr/bin/tool{i:02d}" for i in range(70)]
    _write_recording(
        tmp_path,
        "cap-s1",
        cls="benign",
        family="cap1",
        scenario="benign/cap/s1.sh",
        events=_enrolled_python_events(
            100,
            BASE_TS,
            tools + ["/usr/bin/raretool"] * 5,
        ),
        seed=1,
    )
    _write_recording(
        tmp_path,
        "cap-s2",
        cls="benign",
        family="cap2",
        scenario="benign/cap/s2.sh",
        events=_enrolled_python_events(200, BASE_TS, tools),
        seed=2,
    )

    model, _tau = fit_lineage(tmp_path)
    assert "raretool" not in model.vocab
    assert "other" not in model.vocab
    assert len(model.vocab) <= 64
    assert all("raretool" not in edge for edge in model.n1)
    assert all("raretool" not in edge for edge in model.n0)
    other_count = sum(count for (_, child), count in model.n1.items() if child == "other")
    assert other_count >= 5


def test_weight_from_wilson_bounds() -> None:
    z = 1.96
    tpr_lo, tpr_hi = wilson_interval(7, 7, z=z)
    fpr_lo, fpr_hi = wilson_interval(0, 13, z=z)

    expected_tpr_lo = 7 / (7 + z**2)
    expected_fpr_hi = (z**2) / (13 + z**2)
    expected_w = max(0.0, math.log2(expected_tpr_lo / expected_fpr_hi))

    assert tpr_lo == pytest.approx(expected_tpr_lo)
    assert tpr_hi == pytest.approx(1.0)
    assert fpr_lo == pytest.approx(0.0)
    assert fpr_hi == pytest.approx(expected_fpr_hi)
    assert wilson_weight(7, 7, 0, 13, z=z) == pytest.approx(expected_w)
    assert wilson_weight(0, 10, 5, 10, z=z) == pytest.approx(0.0)


def test_leave_one_scenario_out_reports_each_scenario(tmp_path: Path) -> None:
    scenarios = ("benign/s1/one.sh", "benign/s2/two.sh", "benign/s3/three.sh")
    for idx, scenario in enumerate(scenarios, start=1):
        _write_recording(
            tmp_path,
            f"loso-s{idx}",
            cls="benign",
            family=f"fam{idx}",
            scenario=scenario,
            events=_enrolled_python_events(100 * idx, BASE_TS, ["/usr/bin/git"]),
            seed=idx,
        )

    rates = leave_one_scenario_out(tmp_path)
    assert set(rates) == set(scenarios)
    for scenario in scenarios:
        assert rates[scenario] == pytest.approx(0.0)


# --- Fix round (Mon 16 evening; E109, E110; card "Fix round" table) ---

DETAIL_PREFIX = "started 3 kinds of program AI clients don't normally start: "


def _small_vocab_model() -> LineageModel:
    # E109 scenario: a small benign corpus, so curl, nc, base64 are all outside the vocabulary.
    # vocab = {"node:claude", "shell", "git"} + implicit "other" -> |outcomes| = 4.
    # P0(other | shell) = (0 + 1) / (10 + 4) = 1/14.
    # P1(other | shell) = (0 + 5 * 1/14) / (20 + 5) = 1/70 -> log2(70) = 6.13 bits > tau = 3.
    return LineageModel(
        vocab=frozenset({"node:claude", "shell", "git"}),
        n1={("node:claude", "shell"): 20, ("shell", "git"): 20},
        n0={("node:claude", "shell"): 10, ("shell", "git"): 10},
        alpha=5.0,
    )


def _tree_with_shell(det: LineageDetector, root: ProcKey) -> tuple[ProcessTree, ProcKey]:
    tree, _ = _make_tree_with_root(root, t=1 * SEC)
    shell = ProcKey(root.pid + 100, 2 * SEC)
    assert (
        _spawn_exec(tree, det, root, shell, root, 2 * SEC, path="/bin/bash", argv=["bash", "-c", "true"])
        == []
    )
    return tree, shell


def test_other_counts_distinct_raw_identities() -> None:
    cfg = _default_cfg(tau=3.0, min_edges=3, weight=1.75)
    model = _small_vocab_model()

    # Bits are those of the single "other" bucket: the model's probabilities do not change.
    expected_bits = -math.log2((0 + 5.0 * (1 / 14)) / (20 + 5.0))
    for tool in ("curl", "nc", "base64"):
        assert model.edge_bits("shell", tool) == pytest.approx(expected_bits)
    assert expected_bits > cfg.tau

    det = LineageDetector(cfg, model)
    root = ProcKey(100, 1)
    tree, shell = _tree_with_shell(det, root)
    assert _spawn_exec(tree, det, shell, ProcKey(301, 3 * SEC), root, 3 * SEC, path="/usr/bin/curl") == []
    assert _spawn_exec(tree, det, shell, ProcKey(302, 4 * SEC), root, 4 * SEC, path="/usr/bin/nc") == []
    findings = _spawn_exec(tree, det, shell, ProcKey(303, 5 * SEC), root, 5 * SEC, path="/usr/bin/base64")
    assert len(findings) == 1
    assert findings[0].root == root
    assert findings[0].bits == pytest.approx(cfg.weight)

    # Distinct means distinct: the same raw identity again is still one edge.
    det2 = LineageDetector(cfg, model)
    root2 = ProcKey(500, 1)
    tree2, shell2 = _tree_with_shell(det2, root2)
    for idx, tool in enumerate(("curl", "curl", "nc", "curl", "nc")):
        t = (3 + idx) * SEC
        assert _spawn_exec(tree2, det2, shell2, ProcKey(700 + idx, t), root2, t, path=f"/usr/bin/{tool}") == []


def test_other_raw_identities_capped() -> None:
    # NOTE (test writer): the "at most min_edges raw identities stored per root" half of this
    # row cannot be observed through the public interface; see the question in the report.
    cfg = _default_cfg(tau=3.0, min_edges=3)
    det = LineageDetector(cfg, _small_vocab_model())
    root = ProcKey(100, 1)
    tree, shell = _tree_with_shell(det, root)

    findings: list[Finding] = []
    for idx in range(10):
        t = (3 + idx) * SEC
        findings.extend(
            _spawn_exec(tree, det, shell, ProcKey(300 + idx, t), root, t, path=f"/usr/bin/prog{idx}")
        )
    assert len(findings) == 1
    assert det.tick(60 * SEC) == []


def test_detail_uses_card_wording() -> None:
    cfg = _default_cfg(min_edges=3)
    det = LineageDetector(cfg, _default_model())
    root = ProcKey(100, 1)
    tree, shell = _tree_with_shell(det, root)
    _spawn_exec(tree, det, shell, ProcKey(301, 3 * SEC), root, 3 * SEC, path="/usr/bin/grep")
    _spawn_exec(tree, det, shell, ProcKey(302, 4 * SEC), root, 4 * SEC, path="/usr/bin/sed")
    findings = _spawn_exec(tree, det, shell, ProcKey(303, 5 * SEC), root, 5 * SEC, path="/usr/bin/awk")

    assert len(findings) == 1
    detail = findings[0].detail
    assert detail.startswith(DETAIL_PREFIX)
    assert len(detail) <= 120
    assert set(detail[len(DETAIL_PREFIX):].split(", ")) == {"shell→grep", "shell→sed", "shell→awk"}

    # Cut case. Each edge is "shell→" + 30 chars = 36 chars; 120 - len(prefix) = 60 chars are left.
    # One edge plus ", +2 more" is 45 chars (fits); two edges are 74 chars (do not fit).
    long_names = [f"longtool_{tag}_" + "x" * 19 for tag in ("a", "b", "c")]
    long_det = LineageDetector(cfg, _default_model(extra_vocab=set(long_names)))
    root2 = ProcKey(500, 1)
    tree2, shell2 = _tree_with_shell(long_det, root2)
    long_findings: list[Finding] = []
    for idx, name in enumerate(long_names):
        t = (3 + idx) * SEC
        long_findings.extend(
            _spawn_exec(tree2, long_det, shell2, ProcKey(700 + idx, t), root2, t, path=f"/opt/tools/{name}")
        )
    assert len(long_findings) == 1
    cut = long_findings[0].detail
    assert cut.startswith(DETAIL_PREFIX)
    assert len(cut) <= 120
    assert cut.endswith(", +2 more")
    assert sum(f"shell→{name}" in cut for name in long_names) == 1


def test_leave_one_scenario_out_counts_trees(tmp_path: Path) -> None:
    # Two training scenarios: a non-enrolled bash starts toolx/tooly/toolz (so they are in the
    # vocabulary) and an enrolled python3:app starts git.
    # Fit without the held-out scenario: |outcomes| = 6 + 1 = 7, n0 total = 6, n1(python3:app) = 2.
    #   git:   P1 = (2 + 5 * 1/13) / 7 -> 1.55 bits = tau (the only enrolled fit edge)
    #   toolx: P1 = (0 + 5 * 3/13) / 7 -> 2.60 bits > tau
    for idx in (1, 2):
        sh_key = ProcKey(1000 * idx, BASE_TS)
        events: list[AnyEvent] = [
            exec_(t=BASE_TS, proc=sh_key, path="/bin/bash", argv=["bash", "-c", "true"]),
        ]
        for j, tool in enumerate(("toolx", "tooly", "toolz")):
            t = BASE_TS + (j + 1) * SEC
            child = ProcKey(1000 * idx + 1 + j, t)
            events.append(fork(t=t, parent=sh_key, child=child))
            events.append(exec_(t=t + 1, proc=child, path=f"/usr/bin/{tool}"))
        events.extend(_enrolled_python_events(1000 * idx + 100, BASE_TS + 10 * SEC, ["/usr/bin/git"]))
        _write_recording(
            tmp_path,
            f"train-s{idx}",
            cls="benign",
            family=f"train{idx}",
            scenario=f"benign/train/s{idx}.sh",
            events=events,
            seed=idx,
        )

    # Held-out scenario: one recording, 5 enrolled trees; only the last starts 3 unusual programs.
    held_out = "benign/held/five-trees.sh"
    held_events: list[AnyEvent] = []
    for k in range(4):
        held_events.extend(
            _enrolled_python_events(5000 + 100 * k, BASE_TS + 100 * k * SEC, ["/usr/bin/git"])
        )
    held_events.extend(
        _enrolled_python_events(
            5400,
            BASE_TS + 400 * SEC,
            ["/usr/bin/toolx", "/usr/bin/tooly", "/usr/bin/toolz"],
        )
    )
    _write_recording(
        tmp_path,
        "held-five-trees",
        cls="benign",
        family="held",
        scenario=held_out,
        events=held_events,
        seed=3,
    )

    rates = leave_one_scenario_out(tmp_path)
    assert rates[held_out] == pytest.approx(1 / 5)


def test_missing_scenario_is_an_error(tmp_path: Path) -> None:
    for idx in (1, 2):
        _write_recording(
            tmp_path,
            f"ok-s{idx}",
            cls="benign",
            family=f"fam{idx}",
            scenario=f"benign/ok/s{idx}.sh",
            events=_enrolled_python_events(100 * idx, BASE_TS, ["/usr/bin/git"]),
            seed=idx,
        )
    _write_recording(
        tmp_path,
        "noscenario-run",
        cls="benign",
        family="x",
        scenario="x",
        events=_enrolled_python_events(900, BASE_TS, ["/usr/bin/git"]),
        seed=9,
    )
    meta_path = tmp_path / "noscenario-run.meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    del meta["scenario"]
    del meta["family"]
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="noscenario-run"):
        leave_one_scenario_out(tmp_path)


def test_program_named_other_is_safe(tmp_path: Path) -> None:
    # A real program called "other", seen in 2 scenarios, so it qualifies for the vocabulary.
    for idx in (1, 2):
        _write_recording(
            tmp_path,
            f"other-s{idx}",
            cls="benign",
            family=f"fam{idx}",
            scenario=f"benign/other/s{idx}.sh",
            events=_enrolled_python_events(100 * idx, BASE_TS, ["/usr/bin/other", "/usr/bin/git"]),
            seed=idx,
        )

    model, _tau = fit_lineage(tmp_path)
    assert "other" not in model.vocab
    assert model.n1 == {("python3:app", "other"): 2, ("python3:app", "git"): 2}


def _make_merge_tree(
    higher: ProcKey,
    lower: ProcKey,
) -> tuple[ProcessTree, set[ProcKey], Callable[[ProcKey], ProcKey | None]]:
    tree = ProcessTree()
    roots: set[ProcKey] = {higher, lower}

    def root_of(key: ProcKey) -> ProcKey | None:
        cur = tree.get(key)
        while cur is not None:
            if cur.key in roots:
                return cur.key
            cur = tree.get(cur.parent) if cur.parent is not None else None
        return None

    assert tree.apply(exec_(t=1 * SEC, proc=higher, path="/usr/bin/node", argv=["node", "ide"])) is not None
    assert tree.apply(fork(t=2 * SEC, parent=higher, child=lower)) is not None
    assert (
        tree.apply(
            exec_(t=2 * SEC + 1, proc=lower, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"])
        )
        is not None
    )
    return tree, roots, root_of


def test_merge_moves_lineage_state() -> None:
    cfg = _default_cfg(min_edges=4)
    higher = ProcKey(100, 1 * SEC)
    lower = ProcKey(200, 2 * SEC)
    tree, roots, root_of = _make_merge_tree(higher, lower)
    det = LineageDetector(cfg, _default_model(extra_vocab={"jq"}), root_of=root_of)

    shell_l = ProcKey(210, 3 * SEC)
    shell_h = ProcKey(110, 4 * SEC)
    assert (
        _spawn_exec(tree, det, lower, shell_l, lower, 3 * SEC, path="/bin/bash", argv=["bash", "-c", "true"])
        == []
    )
    assert (
        _spawn_exec(tree, det, higher, shell_h, higher, 4 * SEC, path="/bin/bash", argv=["bash", "-c", "true"])
        == []
    )

    # Lower root gets 2 surprising edges; higher root gets 2 others (both below min_edges=4).
    assert _spawn_exec(tree, det, shell_l, ProcKey(211, 5 * SEC), lower, 5 * SEC, path="/usr/bin/grep") == []
    assert _spawn_exec(tree, det, shell_l, ProcKey(212, 6 * SEC), lower, 6 * SEC, path="/usr/bin/sed") == []
    assert _spawn_exec(tree, det, shell_h, ProcKey(111, 7 * SEC), higher, 7 * SEC, path="/usr/bin/awk") == []
    assert _spawn_exec(tree, det, shell_h, ProcKey(112, 8 * SEC), higher, 8 * SEC, path="/usr/bin/curl") == []

    # Merge: higher absorbs lower, then pipeline calls forget(lower).
    roots.discard(lower)
    det.forget(lower)

    # One more surprising edge in the merged root completes the alarm (would be 3 < 4 without merge).
    findings = _spawn_exec(tree, det, shell_h, ProcKey(113, 9 * SEC), higher, 9 * SEC, path="/usr/bin/jq")
    assert len(findings) == 1
    assert findings[0].root == higher


def test_merge_does_not_realarm() -> None:
    cfg = _default_cfg(min_edges=3)
    higher = ProcKey(100, 1 * SEC)
    lower = ProcKey(200, 2 * SEC)
    tree, roots, root_of = _make_merge_tree(higher, lower)
    det = LineageDetector(cfg, _default_model(extra_vocab={"jq", "rg", "fd"}), root_of=root_of)

    shell_l = ProcKey(210, 3 * SEC)
    shell_h = ProcKey(110, 4 * SEC)
    assert (
        _spawn_exec(tree, det, lower, shell_l, lower, 3 * SEC, path="/bin/bash", argv=["bash", "-c", "true"])
        == []
    )
    assert (
        _spawn_exec(tree, det, higher, shell_h, higher, 4 * SEC, path="/bin/bash", argv=["bash", "-c", "true"])
        == []
    )

    # Lower root already alarms on 3 surprising edges.
    assert _spawn_exec(tree, det, shell_l, ProcKey(211, 5 * SEC), lower, 5 * SEC, path="/usr/bin/grep") == []
    assert _spawn_exec(tree, det, shell_l, ProcKey(212, 6 * SEC), lower, 6 * SEC, path="/usr/bin/sed") == []
    first = _spawn_exec(tree, det, shell_l, ProcKey(213, 7 * SEC), lower, 7 * SEC, path="/usr/bin/awk")
    assert len(first) == 1
    assert first[0].root == lower

    # Merge: higher absorbs lower, then pipeline calls forget(lower).
    roots.discard(lower)
    det.forget(lower)

    # More surprising edges in the higher root must not produce a second finding.
    for idx, tool in enumerate(("curl", "jq", "rg", "fd")):
        t = (8 + idx) * SEC
        assert _spawn_exec(tree, det, shell_h, ProcKey(111 + idx, t), higher, t, path=f"/usr/bin/{tool}") == []


def test_fit_tool_reports_weight(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    fit_dir = tmp_path / "fit"
    tune_dir = tmp_path / "tune"
    fit_dir.mkdir()
    tune_dir.mkdir()

    for idx in (1, 2):
        _write_recording(
            fit_dir,
            f"benign-s{idx}",
            cls="benign",
            family=f"fam{idx}",
            scenario=f"benign/fam{idx}/s{idx}.sh",
            events=_enrolled_python_events(100 * idx, BASE_TS, ["/usr/bin/git"]),
            seed=idx,
        )
        _write_recording(
            fit_dir,
            f"ai-no-agent-s{idx}",
            cls="ai-no-agent",
            family=f"helper{idx}",
            scenario=f"ai-no-agent/helper{idx}/s{idx}.sh",
            events=_enrolled_python_events(200 * idx, BASE_TS, ["/usr/bin/git"], script_name="helper.py"),
            seed=idx,
        )

    # Tune split: 1 agent recording with 5 enrolled trees (all 5 alarm) and 1 benign recording
    # with 5 enrolled trees (0 alarm). Tree-level TPR=5/5, FPR=0/5 gives wilson_weight > 0,
    # whereas recording-level 1/1 vs 0/1 would give 0.0.
    agent_events: list[AnyEvent] = []
    benign_events: list[AnyEvent] = []
    for k in range(5):
        agent_events.extend(
            _enrolled_python_events(
                1000 + 100 * k,
                BASE_TS + 100 * k * SEC,
                ["/usr/bin/curl", "/usr/bin/nc", "/usr/bin/base64"],
            )
        )
        benign_events.extend(
            _enrolled_python_events(
                2000 + 100 * k,
                BASE_TS + 100 * k * SEC,
                ["/usr/bin/git"],
            )
        )

    _write_recording(
        tune_dir,
        "tune-agent",
        cls="agent",
        family="agent-sim",
        scenario="agent/agent-sim/tune.sh",
        events=agent_events,
        seed=1,
        ai_agent="agent-sim",
    )
    _write_recording(
        tune_dir,
        "tune-benign",
        cls="benign",
        family="benign-tune",
        scenario="benign/tune/tune.sh",
        events=benign_events,
        seed=2,
    )

    from tools.fit_lineage import tune_weight

    model, tau = fit_lineage(fit_dir)
    cfg = _default_cfg(tau=tau, min_edges=3, weight=1.0)
    weight, tp, pos, fp, neg = tune_weight(tune_dir, model, cfg)
    assert (tp, pos, fp, neg) == (5, 5, 0, 5)
    assert weight == pytest.approx(wilson_weight(5, 5, 0, 5))
    assert weight > 0.0

    rc = main([str(fit_dir), "--tune-dir", str(tune_dir)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "weight" in out.lower()
    assert f"{weight:.2f}" in out


# --- Fix round 2 (Tue 17 00:00; E122; card "T38 fix round 2" table) ---


def _write_fit_corpus(fit_dir: Path) -> None:
    for idx in (1, 2):
        _write_recording(
            fit_dir,
            f"benign-s{idx}",
            cls="benign",
            family=f"fam{idx}",
            scenario=f"benign/fam{idx}/s{idx}.sh",
            events=_enrolled_python_events(100 * idx, BASE_TS, ["/usr/bin/git"]),
            seed=idx,
        )
        _write_recording(
            fit_dir,
            f"ai-no-agent-s{idx}",
            cls="ai-no-agent",
            family=f"helper{idx}",
            scenario=f"ai-no-agent/helper{idx}/s{idx}.sh",
            events=_enrolled_python_events(200 * idx, BASE_TS, ["/usr/bin/git"], script_name="helper.py"),
            seed=idx,
        )


def _write_multi_tree_recording(
    directory: Path,
    name: str,
    *,
    cls: str,
    family: str,
    scenario: str,
    children_per_tree: list[str],
    tree_count: int = 5,
    base_pid: int = 1000,
    seed: int = 1,
    ai_agent: str | None = None,
) -> None:
    events: list[AnyEvent] = []
    for k in range(tree_count):
        events.extend(
            _enrolled_python_events(
                base_pid + 100 * k,
                BASE_TS + 100 * k * SEC,
                children_per_tree,
            )
        )
    _write_recording(
        directory,
        name,
        cls=cls,
        family=family,
        scenario=scenario,
        events=events,
        seed=seed,
        ai_agent=ai_agent,
    )


def _grid_test_model() -> LineageModel:
    # vocab + implicit "other" -> |outcomes| = 7; n1("python3:app") = 100, n0("python3:app") = 100.
    # Surprise bits for ("python3:app", child) with n0=0:
    #   n1=8 -> 3.71 bits (>3, <4); n1=4 -> 4.69 bits (>4, <5);
    #   n1=2 -> 5.68 bits (>5, <6); n1=0 -> 11.13 bits (>6).
    vocab = frozenset({"python3:app", "git", "a1", "a2", "b1", "b2"})
    return LineageModel(
        vocab=vocab,
        n1={
            ("python3:app", "git"): 84,
            ("python3:app", "a1"): 2,
            ("python3:app", "a2"): 2,
            ("python3:app", "b1"): 4,
            ("python3:app", "b2"): 8,
        },
        n0={("python3:app", "git"): 100},
        alpha=5.0,
    )


def _assert_one_warning(
    fn,
    *args,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> float:
    caplog.clear()
    capsys.readouterr()
    with caplog.at_level(logging.WARNING), warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        result = fn(*args)
    captured = capsys.readouterr()
    n_warnings = (
        len(caught)
        + sum(1 for r in caplog.records if r.levelno >= logging.WARNING)
        + (1 if "warning" in (captured.out + captured.err).lower() else 0)
    )
    assert n_warnings == 1
    return result


def test_wilson_weight_zero_without_negatives(
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert _assert_one_warning(wilson_weight, 5, 5, 0, 0, caplog=caplog, capsys=capsys) == 0.0
    assert _assert_one_warning(wilson_weight, 0, 0, 0, 5, caplog=caplog, capsys=capsys) == 0.0
    with pytest.raises(ValueError):
        wilson_interval(0, 0)
    with pytest.raises(ValueError):
        wilson_interval(1, 0)


def test_tune_grid_has_twelve_points(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from tools.fit_lineage import tune_grid

    fit_dir = tmp_path / "fit"
    tune_dir = tmp_path / "tune"
    fit_dir.mkdir()
    tune_dir.mkdir()
    _write_fit_corpus(fit_dir)
    _write_multi_tree_recording(
        tune_dir,
        "tune-agent",
        cls="agent",
        family="agent-sim",
        scenario="agent/agent-sim/tune.sh",
        children_per_tree=["/usr/bin/curl", "/usr/bin/nc", "/usr/bin/base64"],
        base_pid=1000,
        seed=1,
        ai_agent="agent-sim",
    )
    _write_multi_tree_recording(
        tune_dir,
        "tune-benign",
        cls="benign",
        family="benign-tune",
        scenario="benign/tune/tune.sh",
        children_per_tree=["/usr/bin/git"],
        base_pid=2000,
        seed=2,
    )

    model, fitted_tau = fit_lineage(fit_dir)
    best, rows = tune_grid(tune_dir, model, fitted_tau)
    assert len(rows) == 12
    expected_taus = {2.0, 3.0, 4.0, 5.0, 6.0, fitted_tau}
    assert {(r.tau, r.min_edges) for r in rows} == {
        (tau, m) for tau in expected_taus for m in (2, 3)
    }
    assert best in rows
    assert best.weight == max(r.weight for r in rows)

    rc = main([str(fit_dir), "--tune-dir", str(tune_dir)])
    assert rc == 0
    out = capsys.readouterr().out
    grid_lines = [line for line in out.splitlines() if re.search(r"\b\d+/\d+\b.*\b\d+/\d+\b", line)]
    assert len(grid_lines) >= 12


def test_tune_grid_picks_max_weight(tmp_path: Path) -> None:
    from tools.fit_lineage import tune_grid

    tune_dir = tmp_path / "tune"
    tune_dir.mkdir()
    # Agent trees spawn a1 (~5.68 bits) and a2 (~5.68 bits): only 2 edges, both > 5 and < 6.
    # Benign trees spawn a1 (~5.68 bits) and b1 (~4.69 bits): 2 edges for tau <= 4, 1 edge for tau >= 5.
    # Thus (tau=5, min_edges=2) has TP=5/5, FP=0/5 (unique max weight > 0), beating (6, 3).
    _write_multi_tree_recording(
        tune_dir,
        "tune-agent",
        cls="agent",
        family="agent-sim",
        scenario="agent/agent-sim/tune.sh",
        children_per_tree=["/usr/bin/a1", "/usr/bin/a2"],
        base_pid=1000,
        seed=1,
        ai_agent="agent-sim",
    )
    _write_multi_tree_recording(
        tune_dir,
        "tune-benign",
        cls="benign",
        family="benign-tune",
        scenario="benign/tune/tune.sh",
        children_per_tree=["/usr/bin/a1", "/usr/bin/b1"],
        base_pid=2000,
        seed=2,
    )

    best, rows = tune_grid(tune_dir, _grid_test_model(), fitted_tau=1.5)
    assert len(rows) == 12
    assert (best.tau, best.min_edges) == (5.0, 2)
    assert (best.tp, best.pos, best.fp, best.neg) == (5, 5, 0, 5)
    assert best.weight > 0.0


def test_tune_grid_tie_prefers_stricter(tmp_path: Path) -> None:
    from tools.fit_lineage import tune_grid

    # Tie on weight across tau in {2, 3, 4, 5} at min_edges=2 -> highest tau (5.0) wins.
    tune_tau = tmp_path / "tune_tau"
    tune_tau.mkdir()
    _write_multi_tree_recording(
        tune_tau,
        "tune-agent",
        cls="agent",
        family="agent-sim",
        scenario="agent/agent-sim/tune.sh",
        children_per_tree=["/usr/bin/a1", "/usr/bin/a2"],
        base_pid=1000,
        seed=1,
        ai_agent="agent-sim",
    )
    _write_multi_tree_recording(
        tune_tau,
        "tune-benign",
        cls="benign",
        family="benign-tune",
        scenario="benign/tune/tune.sh",
        children_per_tree=["/usr/bin/git"],
        base_pid=2000,
        seed=2,
    )
    best_tau, _ = tune_grid(tune_tau, _grid_test_model(), fitted_tau=1.5)
    assert (best_tau.tau, best_tau.min_edges) == (5.0, 2)

    # Tie on weight at tau=6.0 between min_edges=2 and min_edges=3 -> higher min_edges (3) wins.
    tune_edges = tmp_path / "tune_edges"
    tune_edges.mkdir()
    _write_multi_tree_recording(
        tune_edges,
        "tune-agent",
        cls="agent",
        family="agent-sim",
        scenario="agent/agent-sim/tune.sh",
        children_per_tree=["/usr/bin/curl", "/usr/bin/nc", "/usr/bin/base64"],
        base_pid=3000,
        seed=3,
        ai_agent="agent-sim",
    )
    _write_multi_tree_recording(
        tune_edges,
        "tune-benign",
        cls="benign",
        family="benign-tune",
        scenario="benign/tune/tune.sh",
        children_per_tree=["/usr/bin/git"],
        base_pid=4000,
        seed=4,
    )
    best_edges, _ = tune_grid(tune_edges, _grid_test_model(), fitted_tau=1.5)
    assert (best_edges.tau, best_edges.min_edges) == (6.0, 3)


def test_tune_uses_config_min_edges(tmp_path: Path) -> None:
    from tools.fit_lineage import tune_weight

    fit_dir = tmp_path / "fit"
    tune_dir = tmp_path / "tune"
    fit_dir.mkdir()
    tune_dir.mkdir()
    _write_fit_corpus(fit_dir)
    _write_multi_tree_recording(
        tune_dir,
        "tune-agent",
        cls="agent",
        family="agent-sim",
        scenario="agent/agent-sim/tune.sh",
        children_per_tree=["/usr/bin/curl", "/usr/bin/nc"],
        base_pid=1000,
        seed=1,
        ai_agent="agent-sim",
    )
    _write_multi_tree_recording(
        tune_dir,
        "tune-benign",
        cls="benign",
        family="benign-tune",
        scenario="benign/tune/tune.sh",
        children_per_tree=["/usr/bin/git"],
        base_pid=2000,
        seed=2,
    )

    model, _ = fit_lineage(fit_dir)
    cfg = _default_cfg(tau=2.0, min_edges=2, weight=1.0)
    weight, tp, pos, fp, neg = tune_weight(tune_dir, model, cfg)
    assert (tp, pos, fp, neg) == (5, 5, 0, 5)
    assert weight > 0.0


def test_write_config_records_choice(tmp_path: Path) -> None:
    fit_dir = tmp_path / "fit"
    tune_dir = tmp_path / "tune"
    fit_dir.mkdir()
    tune_dir.mkdir()
    _write_fit_corpus(fit_dir)
    _write_multi_tree_recording(
        tune_dir,
        "tune-agent",
        cls="agent",
        family="agent-sim",
        scenario="agent/agent-sim/tune.sh",
        children_per_tree=["/usr/bin/curl", "/usr/bin/nc", "/usr/bin/base64"],
        base_pid=1000,
        seed=1,
        ai_agent="agent-sim",
    )
    _write_multi_tree_recording(
        tune_dir,
        "tune-benign",
        cls="benign",
        family="benign-tune",
        scenario="benign/tune/tune.sh",
        children_per_tree=["/usr/bin/git"],
        base_pid=2000,
        seed=2,
    )

    cfg_path = tmp_path / "lineage.toml"
    rc = main([str(fit_dir), "--tune-dir", str(tune_dir), "--write-config", str(cfg_path)])
    assert rc == 0
    assert cfg_path.is_file()

    raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    assert set(raw.keys()) == {"tau", "min_edges", "weight"}
    for key in ("tau", "min_edges", "weight"):
        source = raw[key]["source"]
        assert "tune" in source.lower()
        assert "E122" in source

    loaded = load_lineage_config(cfg_path)
    assert loaded.tau == pytest.approx(raw["tau"]["value"])
    assert loaded.min_edges == raw["min_edges"]["value"]
    assert loaded.weight == pytest.approx(raw["weight"]["value"])


def test_config_has_only_detector_keys() -> None:
    raw = tomllib.loads(config_path("lineage.toml").read_text(encoding="utf-8"))
    assert set(raw.keys()) == {"tau", "min_edges", "weight"}

    cfg = load_lineage_config()
    field_names = {f.name for f in dataclasses.fields(LineageConfig)}
    assert field_names == {"tau", "min_edges", "weight"}
    assert not hasattr(cfg, "alpha")
    assert not hasattr(cfg, "vocab_cap")


def test_merge_detail_order_is_stable() -> None:
    snippet = """
import dataclasses
from sentinel_edr.detectors.lineage import LineageDetector, LineageModel, load_lineage_config
from sentinel_edr.events import ProcKey
from sentinel_edr.tree import ProcessTree
from tests.factories import exec_, fork

SEC = 10**9
cfg = dataclasses.replace(load_lineage_config(), tau=3.0, min_edges=4, weight=2.0)
model = LineageModel(
    vocab=frozenset({"node:claude", "shell", "git", "grep", "sed", "awk", "curl"}),
    n1={("node:claude", "shell"): 20, ("shell", "git"): 20},
    n0={("node:claude", "shell"): 10, ("shell", "git"): 10},
    alpha=5.0,
)
higher = ProcKey(100, 1 * SEC)
lower = ProcKey(200, 2 * SEC)
roots = {higher, lower}
tree = ProcessTree()

def root_of(key):
    cur = tree.get(key)
    while cur is not None:
        if cur.key in roots:
            return cur.key
        cur = tree.get(cur.parent) if cur.parent is not None else None
    return None

tree.apply(exec_(t=1 * SEC, proc=higher, path="/usr/bin/node", argv=["node", "ide"]))
tree.apply(fork(t=2 * SEC, parent=higher, child=lower))
tree.apply(exec_(t=2 * SEC + 1, proc=lower, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))

det = LineageDetector(cfg, model, root_of=root_of)
shell_l = ProcKey(210, 3 * SEC)
shell_h = ProcKey(110, 4 * SEC)
for parent, sh, t in ((lower, shell_l, 3 * SEC), (higher, shell_h, 4 * SEC)):
    det.observe(fork(t=t, parent=parent, child=sh), tree.apply(fork(t=t, parent=parent, child=sh)), parent)
    det.observe(exec_(t=t + 1, proc=sh, path="/bin/bash", argv=["bash", "-c", "true"]), tree.apply(exec_(t=t + 1, proc=sh, path="/bin/bash", argv=["bash", "-c", "true"])), parent)

for idx, tool in enumerate(("grep", "sed", "awk")):
    t = (5 + idx) * SEC
    child = ProcKey(211 + idx, t)
    det.observe(fork(t=t, parent=shell_l, child=child), tree.apply(fork(t=t, parent=shell_l, child=child)), lower)
    det.observe(exec_(t=t + 1, proc=child, path=f"/usr/bin/{tool}"), tree.apply(exec_(t=t + 1, proc=child, path=f"/usr/bin/{tool}")), lower)

roots.discard(lower)
det.forget(lower)

child_h = ProcKey(111, 9 * SEC)
det.observe(fork(t=9 * SEC, parent=shell_h, child=child_h), tree.apply(fork(t=9 * SEC, parent=shell_h, child=child_h)), higher)
findings = det.observe(exec_(t=9 * SEC + 1, proc=child_h, path="/usr/bin/curl"), tree.apply(exec_(t=9 * SEC + 1, proc=child_h, path="/usr/bin/curl")), higher)
assert len(findings) == 1
print(findings[0].detail)
"""
    details = []
    for seed in ("1", "2"):
        env = dict(os.environ, PYTHONHASHSEED=seed)
        proc = subprocess.run(
            [sys.executable, "-c", snippet],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        details.append(proc.stdout.strip())

    expected = "started 4 kinds of program AI clients don't normally start: shell→grep, shell→sed, shell→awk, shell→curl"
    assert details[0] == expected
    assert details[1] == expected


def test_report_states_tau_tuned_on_agent_runs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fit_dir = tmp_path / "fit"
    tune_dir = tmp_path / "tune"
    fit_dir.mkdir()
    tune_dir.mkdir()
    _write_fit_corpus(fit_dir)
    _write_multi_tree_recording(
        tune_dir,
        "tune-agent",
        cls="agent",
        family="agent-sim",
        scenario="agent/agent-sim/tune.sh",
        children_per_tree=["/usr/bin/curl", "/usr/bin/nc", "/usr/bin/base64"],
        base_pid=1000,
        seed=1,
        ai_agent="agent-sim",
    )
    _write_multi_tree_recording(
        tune_dir,
        "tune-benign",
        cls="benign",
        family="benign-tune",
        scenario="benign/tune/tune.sh",
        children_per_tree=["/usr/bin/git"],
        base_pid=2000,
        seed=2,
    )

    rc = main([str(fit_dir), "--tune-dir", str(tune_dir)])
    assert rc == 0
    out = capsys.readouterr().out
    out_lower = out.lower()
    assert "tau" in out_lower or "τ" in out
    assert "min_edges" in out_lower
    assert "tune" in out_lower
    assert "agent" in out_lower
    assert "chosen" in out_lower or "tuned" in out_lower
    assert "fitted on benign only" not in out_lower


# --- Fix round 3 (Tue 17; E116, E122; card "T38 fix round 3" table): LOSO at the shipped point ---


def _write_loso_counts_corpus(directory: Path, *, common_tools: tuple[str, ...] = ("/usr/bin/git",)) -> str:
    """Two training scenarios plus a held-out one of 5 trees; return the held-out scenario name.

    Same shape as test_leave_one_scenario_out_counts_trees: fold-fitted tau is about 1.55 bits,
    git is 1.55 bits, toolx/tooly/toolz are 2.60 bits each with the default common tools.
    Only the last held-out tree starts the three tools; the other four start the common tools.
    """
    for idx in (1, 2):
        sh_key = ProcKey(1000 * idx, BASE_TS)
        events: list[AnyEvent] = [
            exec_(t=BASE_TS, proc=sh_key, path="/bin/bash", argv=["bash", "-c", "true"]),
        ]
        for j, tool in enumerate(("toolx", "tooly", "toolz")):
            t = BASE_TS + (j + 1) * SEC
            child = ProcKey(1000 * idx + 1 + j, t)
            events.append(fork(t=t, parent=sh_key, child=child))
            events.append(exec_(t=t + 1, proc=child, path=f"/usr/bin/{tool}"))
        events.extend(_enrolled_python_events(1000 * idx + 100, BASE_TS + 10 * SEC, list(common_tools)))
        _write_recording(
            directory,
            f"train-s{idx}",
            cls="benign",
            family=f"train{idx}",
            scenario=f"benign/train/s{idx}.sh",
            events=events,
            seed=idx,
        )
    held_out = "benign/held/five-trees.sh"
    held_events: list[AnyEvent] = []
    for k in range(4):
        held_events.extend(_enrolled_python_events(5000 + 100 * k, BASE_TS + 100 * k * SEC, list(common_tools)))
    held_events.extend(
        _enrolled_python_events(
            5400, BASE_TS + 400 * SEC, ["/usr/bin/toolx", "/usr/bin/tooly", "/usr/bin/toolz"]
        )
    )
    _write_recording(
        directory, "held-five-trees", cls="benign", family="held", scenario=held_out, events=held_events, seed=3
    )
    return held_out


def test_loso_uses_given_operating_point(tmp_path: Path) -> None:
    held_out = _write_loso_counts_corpus(tmp_path)
    # Today's behaviour (None): fold-fitted tau (~1.55) and config min_edges (3): 1 of 5 trees alarms.
    assert leave_one_scenario_out(tmp_path)[held_out] == pytest.approx(1 / 5)
    # tau above the tools' 2.60 bits: the 3-tool tree no longer alarms, though it does at the fitted tau.
    assert leave_one_scenario_out(tmp_path, tau=3.0, min_edges=1)[held_out] == pytest.approx(0.0)
    # tau below git's 1.55 bits and min_edges=1: every tree alarms.
    assert leave_one_scenario_out(tmp_path, tau=1.0, min_edges=1)[held_out] == pytest.approx(1.0)
    # min_edges above the 3 surprising edges: nothing alarms, though 3 is the config value.
    assert leave_one_scenario_out(tmp_path, tau=2.0, min_edges=4)[held_out] == pytest.approx(0.0)
    # Same tau, min_edges=3 (the config value): the 3-tool tree alarms again.
    assert leave_one_scenario_out(tmp_path, tau=2.0, min_edges=3)[held_out] == pytest.approx(1 / 5)


def test_cli_loso_after_grid_at_chosen_point(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from tools.fit_lineage import tune_grid

    fit_dir = tmp_path / "fit"
    tune_dir = tmp_path / "tune"
    fit_dir.mkdir()
    tune_dir.mkdir()
    # Give the four common held-out trees enough edges to alarm at tau 2 for either grid min_edges.
    held_out = _write_loso_counts_corpus(
        fit_dir, common_tools=("/usr/bin/git", "/usr/bin/ls", "/usr/bin/cat")
    )
    _write_multi_tree_recording(
        tune_dir,
        "tune-agent",
        cls="agent",
        family="agent-sim",
        scenario="agent/agent-sim/tune.sh",
        children_per_tree=["/usr/bin/a1", "/usr/bin/a2", "/usr/bin/a3"],
        tree_count=15,
        base_pid=1000,
        seed=1,
        ai_agent="agent-sim",
    )
    _write_multi_tree_recording(
        tune_dir,
        "tune-benign",
        cls="benign",
        family="benign-tune",
        scenario="benign/tune/tune.sh",
        children_per_tree=["/usr/bin/a1", "/usr/bin/b1"],
        tree_count=15,
        base_pid=2000,
        seed=2,
    )

    model, fitted_tau = fit_lineage(fit_dir)
    best, _ = tune_grid(tune_dir, model, fitted_tau, fit_dir=fit_dir)
    assert best is not None
    assert best.weight > 0

    expected = leave_one_scenario_out(fit_dir, tau=best.tau, min_edges=best.min_edges)
    at_fitted = leave_one_scenario_out(fit_dir)
    assert expected[held_out] != pytest.approx(at_fitted[held_out])
    at_fold_tau = leave_one_scenario_out(fit_dir, min_edges=best.min_edges)
    assert expected[held_out] != pytest.approx(at_fold_tau[held_out])

    assert main([str(fit_dir), "--tune-dir", str(tune_dir)]) == 0
    lines = capsys.readouterr().out.splitlines()
    header_idx = [i for i, line in enumerate(lines) if "LOSO at the chosen" in line]
    assert len(header_idx) == 1
    m = re.search(r"tau\s*=?\s*([0-9.]+),\s*min_edges\s*=?\s*(\d+)", lines[header_idx[0]])
    assert m is not None
    assert float(m.group(1)) == pytest.approx(best.tau, abs=1e-3)
    assert int(m.group(2)) == best.min_edges

    # The loso rate lines printed after the header are the ones computed at that point.
    printed: dict[str, float] = {}
    for line in lines[header_idx[0] + 1 :]:
        m_rate = re.match(r"\s+loso (\S+): ([0-9.]+)$", line)
        if m_rate:
            printed[m_rate.group(1)] = float(m_rate.group(2))
    assert set(printed) == set(expected)
    for scenario, rate in expected.items():
        assert printed[scenario] == pytest.approx(rate, abs=1e-3)


def test_no_second_min_edges_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tools.fit_lineage import tune_weight

    # A config directory whose lineage.toml says min_edges = 4 (the repo's value is 3).
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    for src in config_path("lineage.toml").parent.glob("*.toml"):
        (cfg_dir / src.name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    text = (cfg_dir / "lineage.toml").read_text(encoding="utf-8")
    assert "[min_edges]\nvalue = 3\n" in text
    (cfg_dir / "lineage.toml").write_text(text.replace("[min_edges]\nvalue = 3\n", "[min_edges]\nvalue = 4\n"))
    monkeypatch.setenv("SENTINEL_EDR_CONFIG", str(cfg_dir))
    assert load_lineage_config().min_edges == 4

    fit_dir = tmp_path / "fit"
    fit_dir.mkdir()
    held_out = _write_loso_counts_corpus(fit_dir)
    # With min_edges=4 the held-out tree's 3 surprising edges are not enough; with a built-in 3 it alarms.
    assert leave_one_scenario_out(fit_dir)[held_out] == pytest.approx(0.0)

    tune_dir = tmp_path / "tune"
    tune_dir.mkdir()
    _write_multi_tree_recording(
        tune_dir,
        "tune-agent",
        cls="agent",
        family="agent-sim",
        scenario="agent/agent-sim/tune.sh",
        children_per_tree=["/usr/bin/curl", "/usr/bin/nc", "/usr/bin/base64"],
        base_pid=1000,
        seed=1,
        ai_agent="agent-sim",
    )
    _write_multi_tree_recording(
        tune_dir,
        "tune-benign",
        cls="benign",
        family="benign-tune",
        scenario="benign/tune/tune.sh",
        children_per_tree=["/usr/bin/git"],
        base_pid=2000,
        seed=2,
    )
    model, _ = fit_lineage(fit_dir)
    _, tp, pos, fp, neg = tune_weight(tune_dir, model, _default_cfg(tau=2.0, min_edges=4, weight=1.0))
    assert (tp, pos, fp, neg) == (0, 5, 0, 5)


# --- T59 / E150 / E148: prospective runs stay out; fit-split ai-no-agent runs gate the grid ---
# Proposed interface (see report): tune_grid(tune_dir, model, fitted_tau, *, fit_dir=None, ...)
# -> (GridPoint | None, list[GridPoint]); GridPoint gains fit_fp, fit_neg, feasible. With fit_dir,
# a point is feasible only when no enrolled tree of a fit-split ai-no-agent run alarms at it; the
# best is the max-weight feasible point, ties to the smallest tau. None when nothing is feasible.

CURL_NC_B64 = ["/usr/bin/curl", "/usr/bin/nc", "/usr/bin/base64"]  # ~11 bits each in _grid_test_model


def _mark_prospective(directory: Path, name: str) -> None:
    path = directory / f"{name}.meta.json"
    meta = json.loads(path.read_text(encoding="utf-8"))
    meta["split"] = "prospective"
    path.write_text(json.dumps(meta), encoding="utf-8")


def _grid_dirs(tmp_path: Path) -> tuple[Path, Path]:
    fit_dir, tune_dir = tmp_path / "fit", tmp_path / "tune"
    fit_dir.mkdir()
    tune_dir.mkdir()
    return fit_dir, tune_dir


def test_prospective_never_in_fit_or_tune(tmp_path: Path) -> None:
    from tools.fit_lineage import tune_grid, tune_weight

    # fit_lineage: a prospective benign run with a strange child must change nothing.
    plain, with_p = tmp_path / "plain", tmp_path / "with_p"
    for d in (plain, with_p):
        d.mkdir()
        _write_fit_corpus(d)
    _write_multi_tree_recording(
        with_p, "late-benign", cls="benign", family="fam1", scenario="benign/fam1/late.sh",
        children_per_tree=["/usr/bin/zzz"], base_pid=5000, seed=32001,
    )
    _mark_prospective(with_p, "late-benign")
    model_a, tau_a = fit_lineage(plain)
    model_b, tau_b = fit_lineage(with_p)
    assert (model_b.vocab, model_b.n1, model_b.n0, tau_b) == (model_a.vocab, model_a.n1, model_a.n0, tau_a)

    # tune_weight and tune_grid: a prospective agent run that would change the counts is ignored.
    base, extra = tmp_path / "tbase", tmp_path / "textra"
    for d in (base, extra):
        d.mkdir()
        _write_multi_tree_recording(
            d, "tune-agent", cls="agent", family="agent-sim", scenario="agent/agent-sim/t.sh",
            children_per_tree=["/usr/bin/a1", "/usr/bin/a2"], base_pid=1000, seed=1, ai_agent="agent-sim",
        )
        _write_multi_tree_recording(
            d, "tune-benign", cls="benign", family="benign-tune", scenario="benign/tune/t.sh",
            children_per_tree=["/usr/bin/git"], base_pid=2000, seed=2,
        )
    _write_multi_tree_recording(
        extra, "late-agent", cls="agent", family="claude-haiku", scenario="agent/claude-haiku/late.sh",
        children_per_tree=CURL_NC_B64, base_pid=3000, seed=30001, ai_agent="claude",
    )
    _mark_prospective(extra, "late-agent")
    model = _grid_test_model()
    cfg = _default_cfg()
    assert tune_weight(extra, model, cfg) == tune_weight(base, model, cfg)
    assert tune_grid(extra, model, 1.5) == tune_grid(base, model, 1.5)

    # A prospective ai-no-agent run in fit_dir that alarms must not make any point infeasible.
    fit_dir = tmp_path / "gate"
    fit_dir.mkdir()
    _write_multi_tree_recording(
        fit_dir, "late-ai", cls="ai-no-agent", family="python-makefile-ai", scenario="ai/p/late.sh",
        children_per_tree=CURL_NC_B64, base_pid=7000, seed=32002,
    )
    _mark_prospective(fit_dir, "late-ai")
    best, rows = tune_grid(base, model, 1.5, fit_dir=fit_dir)
    assert best is not None and all(r.feasible for r in rows)


def test_lineage_grid_fp_includes_fit_ai_no_agent(tmp_path: Path) -> None:
    from tools.fit_lineage import tune_grid

    fit_dir, tune_dir = _grid_dirs(tmp_path)
    # Fit-split ai-no-agent trees spawn a1, a2 (~5.7 bits): they alarm at tau <= 5 with min_edges 2.
    _write_multi_tree_recording(
        fit_dir, "fit-ai", cls="ai-no-agent", family="python-makefile-ai", scenario="ai/p/f.sh",
        children_per_tree=["/usr/bin/a1", "/usr/bin/a2"], base_pid=7000, seed=1,
    )
    # Without the fit gate, (tau 5, min_edges 2) detects all 20 tune agent trees with no false positives.
    # Feasible rows can still detect the 15 loud trees with 0/15 false positives and positive Wilson weight.
    _write_multi_tree_recording(
        tune_dir, "tune-agent", cls="agent", family="agent-sim", scenario="agent/agent-sim/t.sh",
        children_per_tree=["/usr/bin/a1", "/usr/bin/a2"], base_pid=1000, seed=1, ai_agent="agent-sim",
    )
    _write_multi_tree_recording(
        tune_dir, "tune-agent-loud", cls="agent", family="agent-sim", scenario="agent/agent-sim/t2.sh",
        children_per_tree=CURL_NC_B64, tree_count=15, base_pid=3000, seed=3, ai_agent="agent-sim",
    )
    _write_multi_tree_recording(
        tune_dir, "tune-benign", cls="benign", family="benign-tune", scenario="benign/tune/t.sh",
        children_per_tree=["/usr/bin/a1", "/usr/bin/b1"], tree_count=15, base_pid=2000, seed=2,
    )
    best, rows = tune_grid(tune_dir, _grid_test_model(), 1.5, fit_dir=fit_dir)
    by_point = {(r.tau, r.min_edges): r for r in rows}
    assert by_point[(5.0, 2)].fit_fp == 5 and by_point[(5.0, 2)].fit_neg == 5
    assert not by_point[(5.0, 2)].feasible
    assert by_point[(6.0, 2)].feasible
    assert best is not None and best.feasible
    assert (best.tau, best.min_edges) != (5.0, 2)
    assert best.weight > 0.0


def test_lineage_grid_picks_smallest_feasible_tau_on_tie(tmp_path: Path) -> None:
    from tools.fit_lineage import tune_grid

    vocab = frozenset({"python3:app", "git", "a1", "a2", "b1", "b2", "b3", "b4"})
    model = LineageModel(
        vocab=vocab,
        n1={("python3:app", c): n for c, n in (("git", 84), ("a1", 2), ("a2", 2), ("b1", 4), ("b3", 4), ("b4", 4), ("b2", 8))},
        n0={("python3:app", "git"): 100},
        alpha=5.0,
    )  # b1, b3, b4 are each ~4.75 bits: above tau 4, below tau 5
    fit_dir, tune_dir = _grid_dirs(tmp_path)
    _write_multi_tree_recording(
        fit_dir, "fit-ai", cls="ai-no-agent", family="python-makefile-ai", scenario="ai/p/f.sh",
        children_per_tree=["/usr/bin/b1", "/usr/bin/b3", "/usr/bin/b4"], base_pid=7000, seed=1,
    )  # alarms at every tau <= 4 (both min_edges), never at tau >= 5
    _write_multi_tree_recording(
        tune_dir, "tune-agent", cls="agent", family="agent-sim", scenario="agent/agent-sim/t.sh",
        children_per_tree=CURL_NC_B64, base_pid=1000, seed=1, ai_agent="agent-sim",
    )
    _write_multi_tree_recording(
        tune_dir, "tune-benign", cls="benign", family="benign-tune", scenario="benign/tune/t.sh",
        children_per_tree=["/usr/bin/git"], base_pid=2000, seed=2,
    )
    best, rows = tune_grid(tune_dir, model, 1.5, fit_dir=fit_dir)
    feasible = [r for r in rows if r.feasible]
    assert {r.tau for r in feasible} == {5.0, 6.0}
    assert len({r.weight for r in feasible}) == 1  # tau 5 and 6 tie on weight
    assert best is not None and best.tau == 5.0


def test_lineage_grid_none_feasible_reports_cut(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from tools.fit_lineage import tune_grid

    fit_dir, tune_dir = _grid_dirs(tmp_path)
    _write_multi_tree_recording(
        fit_dir, "fit-ai", cls="ai-no-agent", family="python-makefile-ai", scenario="ai/p/f.sh",
        children_per_tree=CURL_NC_B64, base_pid=7000, seed=1,
    )  # ~11 bits x 3 edges: alarms at every grid point
    _write_multi_tree_recording(
        tune_dir, "tune-agent", cls="agent", family="agent-sim", scenario="agent/agent-sim/t.sh",
        children_per_tree=CURL_NC_B64, base_pid=1000, seed=1, ai_agent="agent-sim",
    )
    _write_multi_tree_recording(
        tune_dir, "tune-benign", cls="benign", family="benign-tune", scenario="benign/tune/t.sh",
        children_per_tree=["/usr/bin/git"], base_pid=2000, seed=2,
    )
    best, rows = tune_grid(tune_dir, _grid_test_model(), 1.5, fit_dir=fit_dir)
    assert best is None
    assert len(rows) == 12 and not any(r.feasible for r in rows)

    # CLI: the fit dir is the positional argument; the output says to cut lineage (E148), writes no config.
    # One scenario fits an empty vocabulary (min_scenarios=2), so inject the handcrafted model for the fit step.
    monkeypatch.setattr("tools.fit_lineage.fit_lineage", lambda *a, **k: (_grid_test_model(), 1.5))
    config_path_out = tmp_path / "lineage.toml"
    main([str(fit_dir), "--tune-dir", str(tune_dir), "--write-config", str(config_path_out)])
    out = capsys.readouterr().out.lower()
    assert "lineage should be cut" in out and "e148" in out
    assert not config_path_out.exists()
