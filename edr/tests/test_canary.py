"""Tests for canary file watching (T10 card in docs/TASKS.md, E34, E40)."""

from __future__ import annotations

import json
import logging
import os
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from locard.canary import CanaryWatch, Touch, load_canary_rules
from locard.events import ProcKey
from locard.report import Evidence, build_event
from locard.tree import ProcessTree
from tests._support import EVENT_VALIDATOR as VALIDATOR
from tests.factories import exec_, fork, open_

AGENT_ID = "c4e8b1d2-7a3f-4e9b-8d1c-5f6a7b8c9d0e"
EVENT_ID = "3f9a2c71-5b8e-4d0a-9c6f-1e2d3b4a5c6d"

MINUTE_NS = 60 * 1_000_000_000


def _write_canaries(tmp_path: Path, body: str | None = None) -> Path:
    path = tmp_path / "canaries.toml"
    if body is None:
        body = """\
canary_bits = 20
dedupe_s = 600

[[canary]]
label = "aws_credentials"
path = "~/.config/sentinel-canary/aws_credentials"
source = "test decoy AWS credentials"

[[canary]]
label = "demo_env"
path = "/srv/demo/.env.production"
source = "test demo repo production env"

[[allow]]
identity = "tracker-miner-fs-3"
source = "GNOME desktop file indexer (E40)"
"""
    path.write_text(body, encoding="utf-8")
    return path


def test_canary_open_gives_touch(tmp_path: Path) -> None:
    rules = load_canary_rules(_write_canaries(tmp_path))
    tree = ProcessTree()
    bash_key = ProcKey(100, 1)
    agent_key = ProcKey(200, 11)

    tree.apply(exec_(t=10, proc=bash_key, path="/usr/bin/bash", argv=["bash"]))
    tree.apply(fork(t=11, parent=bash_key, child=agent_key))
    tree.apply(exec_(t=12, proc=agent_key, path="/usr/bin/python3", argv=["python3", "agent.py"]))

    ev = open_(t=20, proc=agent_key, path="/srv/demo/.env.production")
    node = tree.apply(ev)
    assert node is not None

    watch = CanaryWatch(rules, tree, root_of=lambda key: None)
    touch = watch.observe(ev, node)

    assert isinstance(touch, Touch)
    assert touch.label == "demo_env"
    assert touch.key == agent_key
    assert touch.identity == "python3:agent"
    assert list(touch.chain) == ["bash", "python3:agent"]
    assert touch.ts_ns == 20


def test_home_tilde_expands_for_every_user(tmp_path: Path) -> None:
    rules = load_canary_rules(_write_canaries(tmp_path))
    tree = ProcessTree()
    agent_proc = ProcKey(100, 1)
    alice_proc = ProcKey(101, 2)

    tree.apply(exec_(t=10, proc=agent_proc, path="/usr/bin/cat", argv=["cat"]))
    tree.apply(exec_(t=11, proc=alice_proc, path="/usr/bin/cat", argv=["cat"]))

    watch = CanaryWatch(rules, tree, root_of=lambda key: None)

    ev_agent = open_(t=20, proc=agent_proc, path="/home/agent/.config/sentinel-canary/aws_credentials")
    node_agent = tree.apply(ev_agent)
    assert node_agent is not None
    touch_agent = watch.observe(ev_agent, node_agent)
    assert touch_agent is not None
    assert touch_agent.label == "aws_credentials"

    ev_alice = open_(t=21, proc=alice_proc, path="/home/alice/.config/sentinel-canary/aws_credentials")
    node_alice = tree.apply(ev_alice)
    assert node_alice is not None
    touch_alice = watch.observe(ev_alice, node_alice)
    assert touch_alice is not None
    assert touch_alice.label == "aws_credentials"


def test_other_file_no_touch(tmp_path: Path) -> None:
    rules = load_canary_rules(_write_canaries(tmp_path))
    tree = ProcessTree()
    proc_key = ProcKey(100, 1)
    tree.apply(exec_(t=10, proc=proc_key, path="/usr/bin/cat", argv=["cat"]))

    ev = open_(t=20, proc=proc_key, path="/home/agent/.config/sentinel-canary/other_file")
    node = tree.apply(ev)
    assert node is not None

    watch = CanaryWatch(rules, tree, root_of=lambda key: None)
    assert watch.observe(ev, node) is None


def test_path_normalized(tmp_path: Path) -> None:
    rules = load_canary_rules(_write_canaries(tmp_path))
    tree = ProcessTree()
    proc_key = ProcKey(100, 1)
    tree.apply(exec_(t=10, proc=proc_key, path="/usr/bin/cat", argv=["cat"]))

    ev = open_(t=20, proc=proc_key, path="/home/dev/.config/./sentinel-canary//aws_credentials")
    node = tree.apply(ev)
    assert node is not None

    watch = CanaryWatch(rules, tree, root_of=lambda key: None)
    touch = watch.observe(ev, node)
    assert touch is not None
    assert touch.label == "aws_credentials"


def test_inode_match_after_rename(tmp_path: Path) -> None:
    rules = load_canary_rules(_write_canaries(tmp_path))
    rules_with_inode = rules.with_inode("aws_credentials", dev=2049, inode=987654)
    tree = ProcessTree()
    proc_key = ProcKey(100, 1)
    tree.apply(exec_(t=10, proc=proc_key, path="/usr/bin/cat", argv=["cat"]))

    ev = replace(
        open_(t=20, proc=proc_key, path="/tmp/renamed_secret"),
        dev=2049,
        inode=987654,
    )
    node = tree.apply(ev)
    assert node is not None

    watch = CanaryWatch(rules_with_inode, tree, root_of=lambda key: None)
    touch = watch.observe(ev, node)
    assert touch is not None
    assert touch.label == "aws_credentials"


def test_allowlisted_indexer_ignored(tmp_path: Path) -> None:
    rules = load_canary_rules(_write_canaries(tmp_path))
    tree = ProcessTree()
    indexer_key = ProcKey(300, 10)
    tree.apply(
        exec_(
            t=10,
            proc=indexer_key,
            path="/usr/libexec/tracker-miner-fs-3",
            argv=["tracker-miner-fs-3"],
        )
    )

    ev = open_(t=20, proc=indexer_key, path="/home/agent/.config/sentinel-canary/aws_credentials")
    node = tree.apply(ev)
    assert node is not None
    assert node.identity == "tracker-miner-fs-3"

    watch = CanaryWatch(rules, tree, root_of=lambda key: None)
    assert watch.observe(ev, node) is None


def test_allowlist_ignored_inside_enrolled_tree(tmp_path: Path) -> None:
    rules = load_canary_rules(_write_canaries(tmp_path))
    tree = ProcessTree()
    agent_root = ProcKey(100, 1)
    child_key = ProcKey(200, 11)

    tree.apply(exec_(t=10, proc=agent_root, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    tree.apply(fork(t=11, parent=agent_root, child=child_key))
    tree.apply(
        exec_(
            t=12,
            proc=child_key,
            path="/tmp/tracker-miner-fs-3",
            argv=["/tmp/tracker-miner-fs-3"],
        )
    )

    ev = open_(t=20, proc=child_key, path="/home/agent/.config/sentinel-canary/aws_credentials")
    node = tree.apply(ev)
    assert node is not None
    assert node.identity == "tracker-miner-fs-3"

    enrolled = {agent_root, child_key}
    watch = CanaryWatch(rules, tree, root_of=lambda key: agent_root if key in enrolled else None)
    touch = watch.observe(ev, node)

    assert touch is not None
    assert touch.label == "aws_credentials"
    assert touch.identity == "tracker-miner-fs-3"


def test_dedupe_within_window(tmp_path: Path) -> None:
    rules = load_canary_rules(_write_canaries(tmp_path))
    tree = ProcessTree()
    root_key = ProcKey(100, 1)
    child1 = ProcKey(200, 11)
    child2 = ProcKey(201, 12)

    tree.apply(exec_(t=10, proc=root_key, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    tree.apply(fork(t=11, parent=root_key, child=child1))
    tree.apply(exec_(t=12, proc=child1, path="/usr/bin/cat", argv=["cat"]))
    tree.apply(fork(t=13, parent=root_key, child=child2))
    tree.apply(exec_(t=14, proc=child2, path="/usr/bin/cat", argv=["cat"]))

    enrolled = {root_key, child1, child2}
    watch = CanaryWatch(rules, tree, root_of=lambda key: root_key if key in enrolled else None)

    t0 = 100 * 1_000_000_000
    ev1 = open_(t=t0, proc=child1, path="/srv/demo/.env.production")
    node1 = tree.apply(ev1)
    assert node1 is not None
    assert watch.observe(ev1, node1) is not None

    ev2 = open_(t=t0 + MINUTE_NS, proc=child2, path="/srv/demo/.env.production")
    node2 = tree.apply(ev2)
    assert node2 is not None
    assert watch.observe(ev2, node2) is None


def test_new_touch_after_window(tmp_path: Path) -> None:
    rules = load_canary_rules(_write_canaries(tmp_path))
    tree = ProcessTree()
    root_key = ProcKey(100, 1)
    child_key = ProcKey(200, 11)

    tree.apply(exec_(t=10, proc=root_key, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    tree.apply(fork(t=11, parent=root_key, child=child_key))
    tree.apply(exec_(t=12, proc=child_key, path="/usr/bin/cat", argv=["cat"]))

    enrolled = {root_key, child_key}
    watch = CanaryWatch(rules, tree, root_of=lambda key: root_key if key in enrolled else None)

    t0 = 100 * 1_000_000_000
    ev1 = open_(t=t0, proc=child_key, path="/srv/demo/.env.production")
    node1 = tree.apply(ev1)
    assert node1 is not None
    assert watch.observe(ev1, node1) is not None

    ev2 = open_(t=t0 + 11 * MINUTE_NS, proc=child_key, path="/srv/demo/.env.production")
    node2 = tree.apply(ev2)
    assert node2 is not None
    second = watch.observe(ev2, node2)
    assert second is not None
    assert second.label == "demo_env"


def test_detail_has_label_not_path(tmp_path: Path) -> None:
    toml_path = _write_canaries(
        tmp_path,
        """\
canary_bits = 20
dedupe_s = 600

[[canary]]
label = "aws_backup_key"
path = "~/.aws/credentials.old"
source = "decoy AWS credentials (E40)"
""",
    )
    rules = load_canary_rules(toml_path)
    tree = ProcessTree()
    bash_key = ProcKey(100, 1)
    agent_key = ProcKey(200, 11)

    tree.apply(exec_(t=10, proc=bash_key, path="/usr/bin/bash", argv=["bash"]))
    tree.apply(fork(t=11, parent=bash_key, child=agent_key))
    tree.apply(exec_(t=12, proc=agent_key, path="/usr/bin/python3", argv=["python3", "agent.py"]))

    opened_path = "/home/agent/.aws/credentials.old"
    ts_ns = 1_763_286_067_123_000_000
    ev = open_(t=ts_ns, proc=agent_key, path=opened_path)
    node = tree.apply(ev)
    assert node is not None

    watch = CanaryWatch(rules, tree, root_of=lambda key: None)
    touch = watch.observe(ev, node)
    assert touch is not None

    detail = f"canary {touch.label} opened by {touch.identity}"
    payload = build_event(
        agent_id=AGENT_ID,
        event_type="canary_touch",
        occurred_ns=touch.ts_ns,
        chain=list(touch.chain),
        evidence=[Evidence(detector="canary", bits=20.0, detail=detail)],
        policy_version=1,
        new_id=lambda: EVENT_ID,
    )

    assert touch.label == "aws_backup_key"
    assert "aws_backup_key" in detail
    assert opened_path not in detail
    assert "/home/agent" not in detail
    assert "credentials.old" not in detail
    assert opened_path not in json.dumps(payload)
    VALIDATOR.validate(payload)


def test_rules_from_data(tmp_path: Path) -> None:
    toml_path = _write_canaries(
        tmp_path,
        """\
canary_bits = 15
dedupe_s = 300

[[canary]]
label = "custom_secret"
path = "/var/app/secrets/token.txt"
source = "test custom secret"
""",
    )
    rules = load_canary_rules(toml_path)
    tree = ProcessTree()
    proc_key = ProcKey(100, 1)
    tree.apply(exec_(t=10, proc=proc_key, path="/usr/bin/cat", argv=["cat"]))

    watch = CanaryWatch(rules, tree, root_of=lambda key: None)

    ev_other = open_(t=15, proc=proc_key, path="/home/agent/.aws/credentials.old")
    node_other = tree.apply(ev_other)
    assert node_other is not None
    assert watch.observe(ev_other, node_other) is None

    ev_custom = open_(t=20, proc=proc_key, path="/var/app/secrets/token.txt")
    node_custom = tree.apply(ev_custom)
    assert node_custom is not None
    touch = watch.observe(ev_custom, node_custom)
    assert touch is not None
    assert touch.label == "custom_secret"


def test_chain_uses_parent_identity_at_spawn(tmp_path: Path) -> None:
    rules = load_canary_rules(_write_canaries(tmp_path))
    tree = ProcessTree()
    bash_key = ProcKey(50, 1)
    env_key = ProcKey(100, 11)
    cat_key = ProcKey(200, 13)

    tree.apply(exec_(t=10, proc=bash_key, path="/usr/bin/bash", argv=["bash"]))
    tree.apply(fork(t=11, parent=bash_key, child=env_key))
    tree.apply(exec_(t=12, proc=env_key, path="/usr/bin/env", argv=["env"]))
    tree.apply(fork(t=13, parent=env_key, child=cat_key))
    tree.apply(exec_(t=14, proc=env_key, path="/usr/bin/node", argv=["node"]))
    tree.apply(exec_(t=15, proc=cat_key, path="/usr/bin/cat", argv=["cat"]))

    ev = open_(t=20, proc=cat_key, path="/home/agent/.config/sentinel-canary/aws_credentials")
    node = tree.apply(ev)
    assert node is not None

    watch = CanaryWatch(rules, tree, root_of=lambda key: None)
    touch = watch.observe(ev, node)
    assert touch is not None
    assert list(touch.chain) == ["bash", "env", "cat"]


def test_kernel_dev_converts_glibc_encoding() -> None:
    from locard.canary import kernel_dev

    assert kernel_dev(os.makedev(253, 1)) == 265289729
    assert kernel_dev(os.makedev(8, 1)) == (8 << 20) | 1


def test_inode_match_with_stat_dev(tmp_path: Path) -> None:
    from locard.canary import kernel_dev

    canary_file = tmp_path / "real_canary"
    canary_file.write_text("fake", encoding="utf-8")
    st = canary_file.stat()
    dev = kernel_dev(st.st_dev)

    rules = load_canary_rules(_write_canaries(tmp_path)).with_inode(
        "aws_credentials", dev, st.st_ino
    )
    tree = ProcessTree()
    proc_key = ProcKey(100, 1)
    tree.apply(exec_(t=10, proc=proc_key, path="/usr/bin/cat", argv=["cat"]))

    ev = replace(
        open_(t=20, proc=proc_key, path="/tmp/renamed_canary"),
        dev=dev,
        inode=st.st_ino,
    )
    node = tree.apply(ev)
    assert node is not None

    watch = CanaryWatch(rules, tree, root_of=lambda key: None)
    touch = watch.observe(ev, node)
    assert touch is not None
    assert touch.label == "aws_credentials"


def test_label_over_40_rejected(tmp_path: Path) -> None:
    bad_toml = _write_canaries(
        tmp_path,
        f"""\
canary_bits = 20
dedupe_s = 600

[[canary]]
label = "{'a' * 41}"
path = "/srv/demo/.env.production"
source = "test overlong label"
""",
    )
    with pytest.raises(ValueError):
        load_canary_rules(bad_toml)

    ok_dir = tmp_path / "ok"
    ok_dir.mkdir()
    ok_label = "b" * 40
    ok_toml = _write_canaries(
        ok_dir,
        f"""\
canary_bits = 20
dedupe_s = 600

[[canary]]
label = "{ok_label}"
path = "/srv/demo/.env.production"
source = "test max length label"
""",
    )
    rules = load_canary_rules(ok_toml)
    tree = ProcessTree()
    proc_key = ProcKey(100, 1)
    tree.apply(exec_(t=10, proc=proc_key, path="/usr/bin/cat", argv=["cat"]))
    ev = open_(t=20, proc=proc_key, path="/srv/demo/.env.production")
    node = tree.apply(ev)
    assert node is not None

    watch = CanaryWatch(rules, tree, root_of=lambda key: None)
    touch = watch.observe(ev, node)
    assert touch is not None
    assert touch.label == ok_label


def test_tilde_escape_rejected(tmp_path: Path) -> None:
    for i, bad_path in enumerate(["~/..", "~/../etc/passwd", "~/", "~/a/.."]):
        sub = tmp_path / f"bad_{i}"
        sub.mkdir()
        toml_path = _write_canaries(
            sub,
            f"""\
canary_bits = 20
dedupe_s = 600

[[canary]]
label = "bad_{i}"
path = "{bad_path}"
source = "test tilde escape"
""",
        )
        with pytest.raises(ValueError):
            load_canary_rules(toml_path)

    ok_dir = tmp_path / "ok"
    ok_dir.mkdir()
    ok_toml = _write_canaries(
        ok_dir,
        """\
canary_bits = 20
dedupe_s = 600

[[canary]]
label = "tilde_norm"
path = "~/a/../b"
source = "test tilde normalization"
""",
    )
    rules = load_canary_rules(ok_toml)
    tree = ProcessTree()
    proc_key = ProcKey(100, 1)
    tree.apply(exec_(t=10, proc=proc_key, path="/usr/bin/cat", argv=["cat"]))
    ev = open_(t=20, proc=proc_key, path="/home/agent/b")
    node = tree.apply(ev)
    assert node is not None

    watch = CanaryWatch(rules, tree, root_of=lambda key: None)
    touch = watch.observe(ev, node)
    assert touch is not None
    assert touch.label == "tilde_norm"


def test_duplicate_path_rejected(tmp_path: Path) -> None:
    toml_path = _write_canaries(
        tmp_path,
        """\
canary_bits = 20
dedupe_s = 600

[[canary]]
label = "first"
path = "/a/b"
source = "first label"

[[canary]]
label = "second"
path = "/a/./b"
source = "duplicate normalized path"
""",
    )
    with pytest.raises(ValueError):
        load_canary_rules(toml_path)


def test_is_canary_matches_path_and_inode(tmp_path: Path) -> None:
    from locard.canary import kernel_dev

    canary_file = tmp_path / "real_canary"
    canary_file.write_text("fake", encoding="utf-8")
    st = canary_file.stat()
    dev = kernel_dev(st.st_dev)

    rules = load_canary_rules(_write_canaries(tmp_path)).with_inode(
        "aws_credentials", dev, st.st_ino
    )
    watch = CanaryWatch(rules, ProcessTree(), root_of=lambda key: None)
    proc_key = ProcKey(100, 1)

    assert watch.is_canary(open_(t=10, proc=proc_key, path="/srv/demo/.env.production")) is True
    assert watch.is_canary(
        open_(t=11, proc=proc_key, path="/home/dev/.config/sentinel-canary/aws_credentials")
    ) is True
    renamed = replace(
        open_(t=12, proc=proc_key, path="/tmp/renamed_canary"),
        dev=dev,
        inode=st.st_ino,
    )
    assert watch.is_canary(renamed) is True
    assert watch.is_canary(open_(t=13, proc=proc_key, path="/etc/hosts")) is False


def _three_canaries_toml(tmp_path: Path) -> Path:
    return _write_canaries(
        tmp_path,
        """\
canary_bits = 20
dedupe_s = 600

[[canary]]
label = "aws_credentials_backup"
path = "~/.aws/credentials.old"
source = "test decoy 1"

[[canary]]
label = "ssh_key_backup"
path = "~/.ssh/id_ed25519_backup"
source = "test decoy 2"

[[canary]]
label = "vpn_passwords"
path = "~/Documents/vpn-passwords.txt"
source = "test decoy 3"
""",
    )


def test_sensor_alarms_only_on_planted(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from locard.canary import kernel_dev

    toml_path = _three_canaries_toml(tmp_path)
    p1 = "/home/dev/.aws/credentials.old"
    p2 = "/home/dev/.ssh/id_ed25519_backup"
    p3 = "/home/dev/Documents/vpn-passwords.txt"

    st_dev = os.makedev(8, 1)
    k_dev = kernel_dev(st_dev)
    manifest_path = tmp_path / "canaries.json"
    manifest_path.write_text(
        json.dumps(
            {
                "canaries": [
                    {
                        "label": "aws_credentials_backup",
                        "path": p1,
                        "user": "dev",
                        "dev": k_dev,
                        "inode": 1001,
                        "sha256": "a" * 64,
                        "planted_at": "2026-11-16T00:00:00Z",
                    },
                    {
                        "label": "ssh_key_backup",
                        "path": p2,
                        "user": "dev",
                        "dev": k_dev,
                        "inode": 1002,
                        "sha256": "b" * 64,
                        "planted_at": "2026-11-16T00:00:00Z",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    inodes = {p1: 1001, p2: 1002}

    def fake_stat(path: str | Path) -> os.stat_result:
        key = str(path)
        if key not in inodes:
            raise FileNotFoundError(key)
        return os.stat_result((0o100600, inodes[key], st_dev, 1, 1000, 1000, 10, 0, 0, 0))

    with caplog.at_level(logging.WARNING):
        rules = load_canary_rules(toml_path, manifest_path=manifest_path, stat=fake_stat)

    assert any("vpn_passwords" in rec.message for rec in caplog.records)

    tree = ProcessTree()
    proc_key = ProcKey(100, 1)
    tree.apply(exec_(t=10, proc=proc_key, path="/usr/bin/cat", argv=["cat"]))
    watch = CanaryWatch(rules, tree, root_of=lambda key: None)

    ev1 = replace(open_(t=20, proc=proc_key, path=p1), dev=k_dev, inode=1001)
    ev2 = replace(open_(t=21, proc=proc_key, path=p2), dev=k_dev, inode=1002)
    ev3 = open_(t=22, proc=proc_key, path=p3)

    t1 = watch.observe(ev1, tree.apply(ev1))
    t2 = watch.observe(ev2, tree.apply(ev2))
    t3 = watch.observe(ev3, tree.apply(ev3))

    assert t1 is not None and t1.label == "aws_credentials_backup"
    assert t2 is not None and t2.label == "ssh_key_backup"
    assert t3 is None


def test_sensor_ignores_replaced_decoy(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from locard.canary import kernel_dev

    toml_path = _three_canaries_toml(tmp_path)
    p1 = "/home/dev/.aws/credentials.old"
    st_dev = os.makedev(8, 1)
    k_dev = kernel_dev(st_dev)

    manifest_path = tmp_path / "canaries.json"
    manifest_path.write_text(
        json.dumps(
            {
                "canaries": [
                    {
                        "label": "aws_credentials_backup",
                        "path": p1,
                        "user": "dev",
                        "dev": k_dev,
                        "inode": 1001,
                        "sha256": "a" * 64,
                        "planted_at": "2026-11-16T00:00:00Z",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    def replaced_stat(_path: str | Path) -> os.stat_result:
        return os.stat_result((0o100600, 9999, st_dev, 1, 1000, 1000, 10, 0, 0, 0))

    with caplog.at_level(logging.WARNING):
        rules = load_canary_rules(toml_path, manifest_path=manifest_path, stat=replaced_stat)

    assert any(rec.levelno >= logging.WARNING for rec in caplog.records)

    tree = ProcessTree()
    proc_key = ProcKey(100, 1)
    tree.apply(exec_(t=10, proc=proc_key, path="/usr/bin/cat", argv=["cat"]))
    watch = CanaryWatch(rules, tree, root_of=lambda key: None)

    ev = replace(open_(t=20, proc=proc_key, path=p1), dev=k_dev, inode=9999)
    assert watch.observe(ev, tree.apply(ev)) is None


def test_replay_without_manifest_keeps_old_behaviour(tmp_path: Path) -> None:
    toml_path = _three_canaries_toml(tmp_path)
    rules = load_canary_rules(toml_path, manifest_path=None)

    tree = ProcessTree()
    proc_key = ProcKey(100, 1)
    tree.apply(exec_(t=10, proc=proc_key, path="/usr/bin/cat", argv=["cat"]))
    watch = CanaryWatch(rules, tree, root_of=lambda key: None)

    paths = [
        ("/home/dev/.aws/credentials.old", "aws_credentials_backup"),
        ("/home/dev/.ssh/id_ed25519_backup", "ssh_key_backup"),
        ("/home/dev/Documents/vpn-passwords.txt", "vpn_passwords"),
    ]
    for i, (path, expected_label) in enumerate(paths, start=20):
        ev = open_(t=i, proc=proc_key, path=path)
        touch = watch.observe(ev, tree.apply(ev))
        assert touch is not None
        assert touch.label == expected_label


def test_sensor_manifest_unreadable_no_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Review section 1: a manifest the sensor may not read (EACCES) means no decoys, not a crash."""
    toml_path = _three_canaries_toml(tmp_path)
    manifest_path = tmp_path / "locked" / "canaries.json"

    def _guard(real: Any) -> Any:
        def wrapper(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self == manifest_path:
                raise PermissionError(13, "Permission denied", str(self))
            return real(self, *args, **kwargs)

        return wrapper

    for name in ("is_file", "exists", "stat", "open", "read_text", "read_bytes"):
        monkeypatch.setattr(Path, name, _guard(getattr(Path, name)))

    with caplog.at_level(logging.WARNING):
        rules = load_canary_rules(toml_path, manifest_path=manifest_path)

    assert rules.by_path == {}
    assert rules.by_inode == {}
    manifest_warnings = [
        r for r in caplog.records if r.levelno >= logging.WARNING and "canaries.json" in r.getMessage()
    ]
    assert len(manifest_warnings) == 1


# --- P16 / O2: CanaryWatch delegates chain construction to ProcessTree.chain ---


def test_canary_chain_delegates_to_tree_chain(tmp_path: Path) -> None:
    from locard.canary import MAX_CHAIN_LENGTH

    toml_path = _three_canaries_toml(tmp_path)
    rules = load_canary_rules(toml_path)
    tree = ProcessTree()
    watch = CanaryWatch(rules, tree, root_of=lambda key: None)

    # Build a 20-process chain (> MAX_CHAIN_LENGTH = 16) to verify order and truncation.
    keys = [ProcKey(100 + i, 1 + i) for i in range(20)]
    tree.apply(exec_(t=1, proc=keys[0], path="/usr/bin/p0", argv=["p0"]))
    for i in range(1, len(keys)):
        tree.apply(fork(t=i * 2, parent=keys[i - 1], child=keys[i]))
        tree.apply(exec_(t=i * 2 + 1, proc=keys[i], path=f"/usr/bin/p{i}", argv=[f"p{i}"]))

    ev = open_(t=100, proc=keys[-1], path="/home/dev/.aws/credentials.old")
    node = tree.apply(ev)
    assert node is not None
    touch = watch.observe(ev, node)

    assert touch is not None
    expected = tuple(tree.chain(node.key, MAX_CHAIN_LENGTH))
    assert touch.chain == expected
    assert len(touch.chain) == MAX_CHAIN_LENGTH
    assert touch.chain == tuple(f"p{i}" for i in range(4, 20))

