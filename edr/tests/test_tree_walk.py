"""Tests for ProcessTree.ancestors, descendants and chain (T3 card in docs/TASKS.md)."""

from __future__ import annotations

import json
import signal
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from sentinel_edr.events import ProcKey
from sentinel_edr.report import Evidence, build_event
from sentinel_edr.tree import ProcessTree
from tests.factories import exec_, fork

SCHEMAS = Path(__file__).resolve().parents[2] / "contract" / "schemas"
BASE = "https://sentinel.example/schemas/"

AGENT_ID = "c4e8b1d2-7a3f-4e9b-8d1c-5f6a7b8c9d0e"
EVENT_ID = "3f9a2c71-5b8e-4d0a-9c6f-1e2d3b4a5c6d"
TS_NS = 1_763_286_067_123_000_000


def _validator() -> Draft202012Validator:
    resources = [
        (BASE + p.name, Resource.from_contents(json.loads(p.read_text())))
        for p in SCHEMAS.glob("*.schema.json")
    ]
    registry = Registry().with_resources(resources)
    return Draft202012Validator(
        {"$ref": BASE + "agent-event.schema.json#"},
        registry=registry,
        format_checker=FormatChecker(),
    )


VALIDATOR = _validator()


def _bash_claude_python() -> tuple[ProcessTree, ProcKey, ProcKey, ProcKey]:
    tree = ProcessTree()
    bash_key = ProcKey(100, 1)
    claude_key = ProcKey(200, 11)
    py_key = ProcKey(300, 13)

    tree.apply(exec_(t=10, proc=bash_key, path="/usr/bin/bash", argv=["bash"]))
    tree.apply(fork(t=11, parent=bash_key, child=claude_key))
    tree.apply(
        exec_(t=12, proc=claude_key, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"])
    )
    tree.apply(fork(t=13, parent=claude_key, child=py_key))
    tree.apply(exec_(t=14, proc=py_key, path="/usr/bin/python3", argv=["python3"]))
    return tree, bash_key, claude_key, py_key


def test_ancestors_nearest_first() -> None:
    tree, bash_key, claude_key, py_key = _bash_claude_python()

    got = tree.ancestors(py_key)
    assert got == [tree.get(claude_key), tree.get(bash_key)]
    assert [node.identity for node in got] == ["node:claude", "bash"]


def test_ancestors_stop_at_orphan() -> None:
    tree = ProcessTree()
    root_key = ProcKey(100, 1)
    child_key = ProcKey(200, 11)

    tree.apply(exec_(t=10, proc=root_key, path="/usr/bin/bash", argv=["bash"]))
    tree.apply(fork(t=11, parent=root_key, child=child_key))
    tree.apply(exec_(t=12, proc=child_key, path="/usr/bin/python3", argv=["python3"]))

    root = tree.get(root_key)
    assert root is not None
    assert root.parent is None

    assert tree.ancestors(child_key) == [root]
    assert tree.ancestors(root_key) == []


def test_descendants_include_grandchildren() -> None:
    tree = ProcessTree()
    a_key = ProcKey(100, 1)
    b_key = ProcKey(200, 11)
    c_key = ProcKey(300, 13)

    tree.apply(exec_(t=10, proc=a_key, path="/usr/bin/a", argv=["a"]))
    tree.apply(fork(t=11, parent=a_key, child=b_key))
    tree.apply(exec_(t=12, proc=b_key, path="/usr/bin/b", argv=["b"]))
    tree.apply(fork(t=13, parent=b_key, child=c_key))
    tree.apply(exec_(t=14, proc=c_key, path="/usr/bin/c", argv=["c"]))

    got = tree.descendants(a_key)
    assert len(got) == 2
    assert {node.key: node for node in got} == {
        b_key: tree.get(b_key),
        c_key: tree.get(c_key),
    }


def test_chain_root_to_process() -> None:
    tree, _, _, py_key = _bash_claude_python()

    assert tree.chain(py_key) == ["bash", "node:claude", "python3"]


def test_chain_uses_identity_at_spawn() -> None:
    tree = ProcessTree()
    parent_key = ProcKey(100, 1)
    child_key = ProcKey(200, 11)

    tree.apply(exec_(t=10, proc=parent_key, path="/usr/bin/env", argv=["env"]))
    tree.apply(fork(t=11, parent=parent_key, child=child_key))
    tree.apply(exec_(t=12, proc=parent_key, path="/usr/bin/node", argv=["node"]))
    tree.apply(exec_(t=13, proc=child_key, path="/usr/bin/python3", argv=["python3"]))

    parent = tree.get(parent_key)
    assert parent is not None
    assert parent.identity == "node"
    assert tree.chain(child_key) == ["env", "python3"]


def test_chain_truncated_to_near_end() -> None:
    tree = ProcessTree()
    keys = [ProcKey(100 + i, 1 + i) for i in range(20)]

    tree.apply(exec_(t=10, proc=keys[0], path="/usr/bin/proc0", argv=["proc0"]))
    for i in range(1, 20):
        t = 10 + i * 2
        tree.apply(fork(t=t, parent=keys[i - 1], child=keys[i]))
        tree.apply(exec_(t=t + 1, proc=keys[i], path=f"/usr/bin/proc{i}", argv=[f"proc{i}"]))

    got = tree.chain(keys[-1])
    assert len(got) == 16
    assert got[-1] == "proc19"
    assert got == [f"proc{i}" for i in range(4, 20)]


def test_chain_matches_contract() -> None:
    tree, _, _, py_key = _bash_claude_python()
    chain = tree.chain(py_key)

    ev = build_event(
        agent_id=AGENT_ID,
        event_type="agent_detected",
        occurred_ns=TS_NS,
        chain=chain,
        evidence=[Evidence(detector="lineage", bits=3.0, detail="test chain")],
        policy_version=1,
        new_id=lambda: EVENT_ID,
    )
    VALIDATOR.validate(ev)


_T = TypeVar("_T")


def _run_with_timeout(fn: Callable[[], _T], seconds: int = 2) -> _T:
    def _on_alarm(signum: int, frame: object) -> None:
        raise TimeoutError(f"walk did not terminate within {seconds} s")

    prev_handler = signal.signal(signal.SIGALRM, _on_alarm)
    signal.alarm(seconds)
    try:
        return fn()
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, prev_handler)


def test_walks_terminate_on_cycle() -> None:
    tree = ProcessTree()
    a_key = ProcKey(100, 10)
    b_key = ProcKey(200, 20)

    tree.apply(exec_(t=10, proc=a_key, path="/usr/bin/alpha", argv=["alpha"]))
    tree.apply(fork(t=20, parent=a_key, child=b_key))
    tree.apply(exec_(t=21, proc=b_key, path="/usr/bin/beta", argv=["beta"]))
    tree.apply(fork(t=25, parent=b_key, child=a_key))

    anc = _run_with_timeout(lambda: tree.ancestors(a_key))
    desc = _run_with_timeout(lambda: tree.descendants(a_key))
    ch = _run_with_timeout(lambda: tree.chain(a_key))

    anc_keys = [node.key for node in anc]
    desc_keys = [node.key for node in desc]
    assert len(anc_keys) == len(set(anc_keys))
    assert len(desc_keys) == len(set(desc_keys))
    assert len(ch) == len(set(ch))
    assert ch[-1] == "alpha"


def test_descendants_no_duplicates() -> None:
    tree = ProcessTree()
    p1 = ProcKey(100, 10)
    p2 = ProcKey(200, 20)
    c = ProcKey(300, 30)

    tree.apply(exec_(t=10, proc=p1, path="/usr/bin/p1", argv=["p1"]))
    tree.apply(fork(t=11, parent=p1, child=p2))
    tree.apply(fork(t=12, parent=p1, child=c))
    tree.apply(fork(t=13, parent=p2, child=c))

    got_keys = [node.key for node in tree.descendants(p1)]
    assert len(got_keys) == len(set(got_keys))
    assert got_keys.count(c) <= 1
    assert p2 in got_keys


def test_unknown_key_raises() -> None:
    # Q-48: unknown-key behaviour is pending owner decision; tests the Q-48(b) recommendation.
    tree = ProcessTree()
    missing = ProcKey(999, 999)

    for walk in (tree.ancestors, tree.descendants, tree.chain):
        with pytest.raises(KeyError):
            walk(missing)
