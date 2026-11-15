"""Tests for ProcessTree.prune (T4 card in docs/TASKS.md, E80 in docs/DECISIONS.md)."""

from __future__ import annotations

from dataclasses import replace

from sentinel_edr.events import ProcKey
from sentinel_edr.tree import ProcessTree
from tests.factories import exec_, exit_, fork, open_

SEC = 1_000_000_000


def test_live_process_never_pruned() -> None:
    tree = ProcessTree()
    key = ProcKey(100, 1)

    node = tree.apply(exec_(t=10, proc=key, path="/usr/bin/bash", argv=["bash"]))
    assert node is not None

    removed = tree.prune(now_ns=10 + 24 * 3600 * SEC)

    assert removed == []
    assert tree.get(key) is node


def test_recently_exited_kept() -> None:
    tree = ProcessTree()
    key = ProcKey(100, 1)

    tree.apply(exec_(t=10, proc=key, path="/usr/bin/git", argv=["git"]))
    tree.apply(exit_(t=100, proc=key, process_exit=True))

    removed = tree.prune(now_ns=100 + 10 * SEC)

    assert removed == []
    assert tree.get(key) is not None


def test_old_exited_leaf_removed() -> None:
    tree = ProcessTree()
    key = ProcKey(100, 1)

    tree.apply(exec_(t=10, proc=key, path="/usr/bin/git", argv=["git"]))
    tree.apply(exit_(t=100, proc=key, process_exit=True))

    removed = tree.prune(now_ns=100 + 61 * SEC)

    assert removed == [key]
    assert tree.get(key) is None


def test_exited_ancestor_of_live_process_kept() -> None:
    tree = ProcessTree()
    parent_key = ProcKey(100, 1)
    child_key = ProcKey(200, 11)

    tree.apply(exec_(t=10, proc=parent_key, path="/usr/bin/bash", argv=["bash"]))
    tree.apply(fork(t=11, parent=parent_key, child=child_key))
    tree.apply(exec_(t=12, proc=child_key, path="/usr/bin/python3", argv=["python3"]))
    tree.apply(exit_(t=100, proc=parent_key, process_exit=True))

    removed = tree.prune(now_ns=100 + 10 * 60 * SEC)

    assert removed == []
    assert tree.get(parent_key) is not None
    assert tree.get(child_key) is not None
    assert tree.chain(child_key) == ["bash", "python3"]


def test_prune_leaves_no_dangling_children() -> None:
    tree = ProcessTree()
    parent_key = ProcKey(100, 1)
    child_key = ProcKey(200, 11)

    tree.apply(exec_(t=10, proc=parent_key, path="/usr/bin/bash", argv=["bash"]))
    tree.apply(fork(t=11, parent=parent_key, child=child_key))
    tree.apply(exec_(t=12, proc=child_key, path="/usr/bin/git", argv=["git"]))
    tree.apply(exit_(t=100, proc=child_key, process_exit=True))

    removed = tree.prune(now_ns=100 + 61 * SEC)

    parent = tree.get(parent_key)
    assert removed == [child_key]
    assert parent is not None
    assert tree.get(child_key) is None
    assert child_key not in parent.children
    assert tree.descendants(parent_key) == []


def test_pruned_pid_lookup_cleared() -> None:
    tree = ProcessTree()
    old_key = ProcKey(200, 10)

    old_node = tree.apply(exec_(t=10, proc=old_key, path="/usr/bin/git", argv=["git"]))
    assert old_node is not None
    tree.apply(exit_(t=100, proc=old_key, process_exit=True))

    removed = tree.prune(now_ns=100 + 61 * SEC)
    assert removed == [old_key]
    assert tree.get(old_key) is None

    later_t = 100 + 61 * SEC + 1
    new_node = tree.apply(open_(t=later_t, proc=(200, later_t), path="/etc/hosts"))

    assert new_node is not None
    assert new_node is not old_node
    assert new_node.key == ProcKey(200, later_t)
    assert new_node.parent is None
    assert new_node.identity == "proc"
    assert tree.get(old_key) is None
    assert tree.stats.reuses == 0


def test_prune_removes_exited_subtree_in_one_call() -> None:
    tree = ProcessTree()
    parent_key = ProcKey(100, 1)
    child_key = ProcKey(200, 11)

    tree.apply(exec_(t=10, proc=parent_key, path="/usr/bin/bash", argv=["bash"]))
    tree.apply(fork(t=11, parent=parent_key, child=child_key))
    tree.apply(exec_(t=12, proc=child_key, path="/usr/bin/git", argv=["git"]))
    tree.apply(exit_(t=100, proc=child_key, process_exit=True))
    tree.apply(exit_(t=101, proc=parent_key, process_exit=True))

    removed = tree.prune(now_ns=101 + 61 * SEC)

    assert len(removed) == 2
    assert set(removed) == {parent_key, child_key}
    assert tree.get(parent_key) is None
    assert tree.get(child_key) is None


def test_prune_boundary_is_inclusive() -> None:
    tree = ProcessTree()
    key = ProcKey(100, 1)

    tree.apply(exec_(t=10, proc=key, path="/usr/bin/git", argv=["git"]))
    tree.apply(exit_(t=100, proc=key, process_exit=True))

    assert tree.prune(now_ns=100 + 60 * SEC - 1) == []
    assert tree.get(key) is not None

    removed = tree.prune(now_ns=100 + 60 * SEC)
    assert removed == [key]
    assert tree.get(key) is None


def test_prune_keeps_reused_pid_mapping() -> None:
    tree = ProcessTree()
    parent_key = ProcKey(100, 1)
    p1_key = ProcKey(200, 10)
    p2_key = ProcKey(200, 50)

    tree.apply(exec_(t=10, proc=parent_key, path="/usr/bin/bash", argv=["bash"]))
    tree.apply(fork(t=11, parent=parent_key, child=p1_key))
    tree.apply(exec_(t=12, proc=p1_key, path="/usr/bin/git", argv=["git"]))
    tree.apply(exit_(t=20, proc=p1_key, process_exit=True))
    tree.apply(fork(t=50, parent=parent_key, child=p2_key))
    p2 = tree.apply(exec_(t=51, proc=p2_key, path="/usr/bin/node", argv=["node"]))
    assert p2 is not None

    removed = tree.prune(now_ns=20 + 61 * SEC)

    assert removed == [p1_key]
    assert tree.get(p1_key) is None
    assert tree.get(p2_key) is p2
    worker_ev = replace(open_(t=20 + 61 * SEC + 1, proc=p2_key, path="/etc/hosts"), tid=205, thread_start_ns=55)
    assert tree.node_for(worker_ev) is p2
    assert tree.get(ProcKey(200, 55)) is None
