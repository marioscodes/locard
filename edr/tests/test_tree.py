"""Tests for Node and ProcessTree (apply, get, node_for) from T2 card in docs/TASKS.md."""

from dataclasses import replace
from pathlib import Path

import pytest

from sentinel_edr.events import Fork, ProcKey
from sentinel_edr.reader import replay
from sentinel_edr.tree import Node, ProcessTree, load_identity_rules
from tests.factories import exec_, exit_, fork, open_
from tests.recordings import recording_paths


def test_fork_creates_child_linked_to_parent():
    tree = ProcessTree()
    parent_key = ProcKey(100, 1)
    child_key = ProcKey(200, 11)

    tree.apply(exec_(t=10, proc=parent_key, path="/usr/bin/bash", argv=["bash"]))
    tree.apply(fork(t=11, parent=parent_key, child=child_key))

    parent = tree.get(parent_key)
    child = tree.get(child_key)
    assert parent is not None
    assert child is not None
    assert child.key == child_key
    assert child.parent == parent_key
    assert child_key in parent.children


def test_thread_fork_creates_no_node():
    tree = ProcessTree()
    parent_key = ProcKey(100, 1)

    tree.apply(exec_(t=10, proc=parent_key, path="/usr/bin/python3", argv=["python3", "train.py"]))
    ev = fork(t=11, parent=parent_key, child=(105, 11), thread=True)
    assert ev.child_tid != ev.child_pid
    tree.apply(ev)

    assert tree.get(ProcKey(105, 11)) is None
    assert tree.get(ProcKey(100, 11)) is None
    parent = tree.get(parent_key)
    assert parent is not None
    assert parent.children == set()


def test_exec_changes_identity_keeps_key():
    tree = ProcessTree()
    parent_key = ProcKey(100, 1)
    child_key = ProcKey(200, 11)

    tree.apply(exec_(t=10, proc=parent_key, path="/usr/bin/bash", argv=["bash"]))
    tree.apply(fork(t=11, parent=parent_key, child=child_key))
    tree.apply(exec_(t=12, proc=child_key, path="/usr/bin/git", argv=["git", "status"]))

    child = tree.get(child_key)
    assert child is not None
    assert child.key == child_key
    assert child.identity == "git"


def test_fork_without_exec_copies_identity():
    tree = ProcessTree()
    parent_key = ProcKey(100, 1)
    worker_key = ProcKey(200, 11)

    tree.apply(exec_(t=10, proc=parent_key, path="/usr/bin/python3", argv=["python3", "train.py"]))
    tree.apply(fork(t=11, parent=parent_key, child=worker_key))

    worker = tree.get(worker_key)
    assert worker is not None
    assert worker.identity == "python3:train"


def test_child_remembers_parent_identity_at_spawn():
    tree = ProcessTree()
    parent_key = ProcKey(100, 1)
    child_key = ProcKey(200, 11)

    tree.apply(exec_(t=10, proc=parent_key, path="/usr/bin/env", argv=["env"]))
    tree.apply(fork(t=11, parent=parent_key, child=child_key))
    tree.apply(exec_(t=12, proc=parent_key, path="/usr/bin/node", argv=["node"]))

    parent = tree.get(parent_key)
    child = tree.get(child_key)
    assert parent is not None
    assert child is not None
    assert parent.identity == "node"
    assert child.parent_identity_at_spawn == "env"


def test_thread_exit_does_not_end_process():
    tree = ProcessTree()
    key = ProcKey(100, 1)

    tree.apply(exec_(t=10, proc=key, path="/usr/bin/git", argv=["git"]))
    tree.apply(exit_(t=20, proc=key, tid=105, process_exit=False))

    node = tree.get(key)
    assert node is not None
    assert node.exited_ns is None


def test_process_exit_marks_exited():
    tree = ProcessTree()
    key = ProcKey(100, 1)

    tree.apply(exec_(t=10, proc=key, path="/usr/bin/git", argv=["git"]))
    tree.apply(exit_(t=25, proc=key, process_exit=True))

    node = tree.get(key)
    assert node is not None
    assert node.exited_ns == 25


def test_parent_kept_after_reparenting():
    tree = ProcessTree()
    parent_key = ProcKey(100, 1)
    child_key = ProcKey(200, 11)

    tree.apply(exec_(t=10, proc=parent_key, path="/usr/bin/bash", argv=["bash"]))
    tree.apply(fork(t=11, parent=parent_key, child=child_key))
    tree.apply(exit_(t=15, proc=parent_key, process_exit=True))
    reparented_ev = open_(t=20, proc=child_key, path="/etc/hosts")
    assert reparented_ev.ppid == 1
    tree.apply(reparented_ev)

    child = tree.get(child_key)
    assert child is not None
    assert child.parent == parent_key


def test_unknown_process_becomes_orphan_with_hint():
    tree = ProcessTree()
    ev = replace(open_(t=10, proc=(200, 10), path="/etc/hosts"), ppid=500)

    node = tree.apply(ev)
    assert node is not None
    assert node.key == ProcKey(200, 10)
    assert node.parent is None
    assert node.ppid_hint == 500
    assert tree.get(ProcKey(200, 10)) is node


def test_non_main_thread_event_finds_process():
    tree = ProcessTree()
    proc_key = ProcKey(100, 1)

    tree.apply(exec_(t=10, proc=proc_key, path="/usr/bin/python3", argv=["python3", "train.py"]))
    thread_ev = replace(open_(t=20, proc=proc_key, path="/etc/hosts"), tid=105, thread_start_ns=15)

    found = tree.node_for(thread_ev)
    assert found.key == proc_key
    assert tree.get(ProcKey(100, 15)) is None
    assert tree.get(ProcKey(105, 15)) is None


def test_pid_reuse_creates_new_node():
    tree = ProcessTree()
    parent_key = ProcKey(50, 1)
    old_key = ProcKey(200, 10)
    new_key = ProcKey(200, 30)

    tree.apply(exec_(t=5, proc=parent_key, path="/usr/bin/bash", argv=["bash"]))
    tree.apply(fork(t=10, parent=parent_key, child=old_key))
    tree.apply(exec_(t=11, proc=old_key, path="/usr/bin/git", argv=["git"]))
    tree.apply(exit_(t=20, proc=old_key, process_exit=True))
    tree.apply(fork(t=30, parent=parent_key, child=new_key))
    tree.apply(exec_(t=31, proc=new_key, path="/usr/bin/node", argv=["node"]))

    old_node = tree.get(old_key)
    new_node = tree.get(new_key)
    assert old_node is not None
    assert new_node is not None
    assert old_node is not new_node
    assert old_node.key == old_key
    assert old_node.identity == "git"
    assert old_node.exited_ns == 20
    assert new_node.key == new_key
    assert new_node.identity == "node"
    assert new_node.exited_ns is None


def test_get_unknown_key_returns_none():
    tree = ProcessTree()
    assert tree.get(ProcKey(123, 456)) is None


def test_multithread_exit_keeps_node():
    # Order 1: worker thread reports whole-process exit, then main thread does.
    tree = ProcessTree()
    parent_key = ProcKey(100, 1)
    p_key = ProcKey(200, 10)
    child_key = ProcKey(300, 15)

    tree.apply(exec_(t=5, proc=parent_key, path="/usr/bin/bash", argv=["bash"]))
    tree.apply(fork(t=10, parent=parent_key, child=p_key))
    tree.apply(exec_(t=11, proc=p_key, path="/usr/bin/git", argv=["git"]))
    tree.apply(fork(t=15, parent=p_key, child=child_key))

    p = tree.get(p_key)
    assert p is not None
    r1 = tree.apply(replace(exit_(t=20, proc=p_key, tid=205, process_exit=True), thread_start_ns=12))
    r2 = tree.apply(exit_(t=21, proc=p_key, tid=200, process_exit=True))

    assert r1 is p and r2 is p
    assert p.parent == parent_key
    assert p.identity == "git"
    assert child_key in p.children
    assert p.exited_ns is not None
    assert tree.get(ProcKey(200, 12)) is None
    assert tree.get(ProcKey(205, 12)) is None

    # Order 2 (reverse): main thread reports whole-process exit, then worker thread does.
    tree2 = ProcessTree()
    tree2.apply(exec_(t=5, proc=parent_key, path="/usr/bin/bash", argv=["bash"]))
    tree2.apply(fork(t=10, parent=parent_key, child=p_key))
    tree2.apply(exec_(t=11, proc=p_key, path="/usr/bin/git", argv=["git"]))
    tree2.apply(fork(t=15, parent=p_key, child=child_key))

    p2 = tree2.get(p_key)
    assert p2 is not None
    r3 = tree2.apply(exit_(t=20, proc=p_key, tid=200, process_exit=True))
    r4 = tree2.apply(replace(exit_(t=21, proc=p_key, tid=205, process_exit=True), thread_start_ns=12))

    assert r3 is p2 and r4 is p2
    assert p2.parent == parent_key
    assert p2.identity == "git"
    assert child_key in p2.children
    assert p2.exited_ns is not None
    assert tree2.get(ProcKey(200, 12)) is None
    assert tree2.get(ProcKey(205, 12)) is None


def test_event_after_exit_reaches_dead_node():
    tree = ProcessTree()
    p_key = ProcKey(200, 10)

    p = tree.apply(exec_(t=10, proc=p_key, path="/usr/bin/git", argv=["git"]))
    assert p is not None
    tree.apply(exit_(t=20, proc=p_key, process_exit=True))

    late_ev = replace(open_(t=21, proc=p_key, path="/etc/hosts"), tid=205, thread_start_ns=12)
    got = tree.apply(late_ev)

    assert got is p
    assert tree.get(ProcKey(200, 12)) is None
    assert tree.get(ProcKey(205, 12)) is None


def _exited_process_tree() -> tuple[ProcessTree, ProcKey]:
    tree = ProcessTree()
    p_key = ProcKey(200, 10)
    tree.apply(exec_(t=10, proc=p_key, path="/usr/bin/git", argv=["git"]))
    tree.apply(exit_(t=1_000_000_000, proc=p_key, process_exit=True))
    return tree, p_key


def test_thread_exit_within_25ms_not_late():
    tree, p_key = _exited_process_tree()
    tree.apply(replace(exit_(t=1_011_500_000, proc=p_key, tid=205, process_exit=False), thread_start_ns=12))
    assert tree.stats.late_events == 0


def test_thread_exit_after_25ms_late():
    tree, p_key = _exited_process_tree()
    tree.apply(replace(exit_(t=1_026_000_000, proc=p_key, tid=205, process_exit=False), thread_start_ns=12))
    assert tree.stats.late_events == 1


def test_other_events_keep_10ms():
    tree, p_key = _exited_process_tree()
    tree.apply(open_(t=1_011_000_000, proc=p_key, path="/etc/hosts"))
    assert tree.stats.late_events == 1


def test_fork_for_existing_key_updates_node():
    tree = ProcessTree()
    parent_key = ProcKey(100, 1)
    c_key = ProcKey(200, 10)
    grandchild_key = ProcKey(300, 15)

    tree.apply(exec_(t=5, proc=parent_key, path="/usr/bin/env", argv=["env"]))
    tree.apply(exec_(t=11, proc=c_key, path="/usr/bin/git", argv=["git"]))
    tree.apply(fork(t=12, parent=c_key, child=grandchild_key))

    ret = tree.apply(fork(t=10, parent=parent_key, child=c_key))
    c = tree.get(c_key)
    parent = tree.get(parent_key)

    assert c is not None and parent is not None
    assert ret is c
    assert c.identity == "git"
    assert grandchild_key in c.children
    assert c.parent == parent_key
    assert c.parent_identity_at_spawn == "env"
    assert c_key in parent.children


def test_orphan_unsafe_comm_is_unknown():
    tree = ProcessTree()
    n1 = tree.apply(replace(open_(t=10, proc=(200, 10), path="/etc/hosts"), comm="x y"))
    n2 = tree.apply(replace(open_(t=11, proc=(201, 11), path="/etc/hosts"), comm="café"))

    assert n1 is not None and n1.identity == "unknown"
    assert n2 is not None and n2.identity == "unknown"


def test_main_thread_new_start_is_new_process():
    tree = ProcessTree()
    p1_key = ProcKey(200, 10)
    p2_key = ProcKey(200, 30)

    p1 = tree.apply(exec_(t=10, proc=p1_key, path="/usr/bin/git", argv=["git"]))
    assert p1 is not None

    p2 = tree.apply(open_(t=30, proc=p2_key, path="/etc/hosts"))
    assert p2 is not None
    assert p2 is not p1
    assert p2.key == p2_key
    assert tree.get(p1_key) is p1
    assert tree.get(p2_key) is p2
    assert p1.identity == "git"
    assert p1.exited_ns is None


def test_orphan_from_worker_thread_not_split():
    tree = ProcessTree()
    worker_ev = replace(open_(t=60, proc=(200, 10), path="/etc/hosts"), tid=205, thread_start_ns=50)
    orphan = tree.apply(worker_ev)
    assert orphan is not None
    assert orphan.key == ProcKey(200, 50)

    main_ev = open_(t=61, proc=(200, 10), path="/etc/hosts")
    got = tree.apply(main_ev)

    assert got is orphan
    assert tree.get(ProcKey(200, 10)) is None
    assert tree.stats.reuses == 0


def test_stats_count_entity_mismatch():
    tree = ProcessTree()
    p_key = ProcKey(100, 1)

    tree.apply(replace(exec_(t=10, proc=p_key, path="/usr/bin/git", argv=["git"]), entity_id=111))
    tree.apply(replace(open_(t=11, proc=p_key, path="/etc/hosts"), entity_id=222))

    assert tree.stats.entity_mismatches == 1


RECORDINGS_DIR = Path(__file__).resolve().parents[1] / "recordings"
RECORDINGS = recording_paths(RECORDINGS_DIR, "*.ndjson")


@pytest.mark.skipif(not RECORDINGS, reason="needs edr/recordings/*.ndjson")
def test_replay_all_recordings_healthy():
    failures: list[str] = []
    for path in RECORDINGS:
        tree = ProcessTree()
        forked_pids: set[int] = set()
        seen_nodes: dict[ProcKey, Node] = {}

        for ev in replay(path):
            if isinstance(ev, Fork) and not ev.is_thread:
                forked_pids.add(ev.child_pid)
            node = tree.apply(ev)
            if node is not None:
                seen_nodes[node.key] = node
            if isinstance(ev, Fork) and not ev.is_thread:
                child = tree.get(ev.child)
                if child is None:
                    failures.append(f"{path.name}: missing child {ev.child}")
                    continue
                seen_nodes[child.key] = child
                if child.parent is not None:
                    parent = tree.get(child.parent)
                    if parent is not None:
                        seen_nodes[parent.key] = parent

        bad_orphans = [n.key for n in seen_nodes.values() if n.parent is None and n.key.pid in forked_pids]
        if bad_orphans:
            failures.append(f"{path.name}: forked-pid orphans={bad_orphans}")
        for counter in ("entity_mismatches", "late_events", "midstream_orphans"):
            val = getattr(tree.stats, counter)
            if val != 0:
                failures.append(f"{path.name}: {counter}={val}")

    assert not failures, "\n".join(failures)


SMOKE = Path(__file__).resolve().parents[1] / "recordings" / "smoke.ndjson"


@pytest.mark.skipif(not SMOKE.exists(), reason="needs edr/recordings/smoke.ndjson (vm.sh fetch)")
def test_smoke_replay_has_only_preexisting_orphans():
    tree = ProcessTree()
    forked_pids: set[int] = set()
    seen_nodes: dict[ProcKey, Node] = {}

    for ev in replay(SMOKE):
        if isinstance(ev, Fork) and not ev.is_thread:
            forked_pids.add(ev.child_pid)
        node = tree.apply(ev)
        if node is not None:
            seen_nodes[node.key] = node
        if isinstance(ev, Fork) and not ev.is_thread:
            child = tree.get(ev.child)
            assert child is not None
            seen_nodes[child.key] = child
            if child.parent is not None:
                parent = tree.get(child.parent)
                if parent is not None:
                    seen_nodes[parent.key] = parent

    orphans = [n for n in seen_nodes.values() if n.parent is None]
    for orphan in orphans:
        assert orphan.key.pid not in forked_pids


def _identity_toml_without_python(tmp_path: Path) -> Path:
    """A copy of config/identity.toml with the [interpreter.python] table removed."""
    source = Path(__file__).resolve().parents[1] / "config" / "identity.toml"
    kept: list[str] = []
    skipping = False
    for line in source.read_text(encoding="utf-8").splitlines(keepends=True):
        if line.startswith("["):
            skipping = line.strip() == "[interpreter.python]"
        if not skipping:
            kept.append(line)
    path = tmp_path / "identity.toml"
    path.write_text("".join(kept), encoding="utf-8")
    return path


def _train_identity(tree: ProcessTree) -> str:
    key = ProcKey(100, 1)
    tree.apply(exec_(t=10, proc=key, path="/usr/bin/python3", argv=["/usr/bin/python3", "/x/train.py"]))
    node = tree.get(key)
    assert node is not None
    return node.identity


def test_process_tree_default_rules_unchanged():
    assert _train_identity(ProcessTree()) == "python3:train"


def test_process_tree_uses_given_identity_rules(tmp_path):
    rules = load_identity_rules(_identity_toml_without_python(tmp_path))
    assert _train_identity(ProcessTree(identity_rules=rules)) == "python3"
