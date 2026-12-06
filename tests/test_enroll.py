"""Tests for locard.enroll (T9: which process trees get scored)."""

from __future__ import annotations

import json
import tomllib
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest

from locard.canary import load_canary_rules
from locard.detectors.taint import load_sensitive_rules
from locard.enroll import Enrollment, Signal, load_ai_signal_rules
from locard.events import AnyEvent, Dns, Fork, ProcKey
from locard.netmap import NetMap
from locard.pipeline import Pipeline
from locard.reader import replay
from locard.tree import ProcessTree
from tests.factories import connect, dns_answer, exec_, fork, open_
from tests.recordings import meta_paths, recording_paths

EDR_ROOT = Path(__file__).resolve().parents[1]
RULES_PATH = EDR_ROOT / "config" / "ai_signals.toml"
DOMAINS_PATH = EDR_ROOT / "config" / "ai_domains.toml"
RECORDINGS_DIR = EDR_ROOT / "recordings"

USER_UIDS = {"dev": 1000, "agent": 1001}


def _step(
    tree: ProcessTree,
    netmap: NetMap,
    enroll: Enrollment,
    ev: AnyEvent,
) -> Signal | None:
    node = tree.apply(ev)
    if node is None:
        return None
    if isinstance(ev, Dns):
        netmap.apply(ev, node.key)
    return enroll.observe(ev, node)


def _new_enrollment(rules_path: Path = RULES_PATH) -> tuple[ProcessTree, NetMap, Enrollment]:
    tree = ProcessTree()
    netmap = NetMap()
    rules = load_ai_signal_rules(rules_path)
    enroll = Enrollment(tree, netmap, rules)
    return tree, netmap, enroll


def _load_domain_matcher(domains_path: Path = DOMAINS_PATH) -> Callable[[str], bool]:
    domains = set(tomllib.loads(domains_path.read_text(encoding="utf-8"))["domains"])

    def matches(name: str) -> bool:
        norm = name.rstrip(".").lower()
        return norm in domains or any(norm.endswith(f".{d}") for d in domains)

    return matches


def _night1_recordings(rec_class: str) -> list[tuple[Path, dict, Path]]:
    found: list[tuple[Path, dict, Path]] = []
    for meta_path in meta_paths(RECORDINGS_DIR, "*.meta.json"):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if meta.get("class") != rec_class:
            continue
        ndjson_path = meta_path.with_name(meta_path.name.removesuffix(".meta.json") + ".ndjson")
        if ndjson_path.exists():
            found.append((meta_path, meta, ndjson_path))
    return found


def test_connect_to_ai_domain_enrolls():
    tree, netmap, enroll = _new_enrollment()
    n = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    assert _step(tree, netmap, enroll, dns_answer(11, n, "api.openai.com", "1.2.3.4")) is None
    sig = _step(tree, netmap, enroll, connect(t=12, proc=n, addr="1.2.3.4", port=443))

    assert sig == Signal(kind="ai_domain", label="api.openai.com", key=n, ts_ns=12)
    assert enroll.root_of(n) == n
    assert enroll.signals(n) == [sig]


def test_subdomain_matches():
    tree, netmap, enroll = _new_enrollment()
    n = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/curl", argv=["curl", "https://eu.api.openai.com"]))
    _step(tree, netmap, enroll, dns_answer(11, n, "eu.api.openai.com", "1.2.3.4"))
    sig = _step(tree, netmap, enroll, connect(t=12, proc=n, addr="1.2.3.4", port=443))

    assert sig is not None
    assert sig.kind == "ai_domain"
    assert "api.openai.com" in sig.label
    assert enroll.root_of(n) == n


def test_lookalike_does_not_match():
    tree, netmap, enroll = _new_enrollment()
    lookalikes = [
        (ProcKey(100, 1), "api.openai.com.evil.net", "1.2.3.4", 10),
        (ProcKey(200, 20), "notapi.openai.com.cn", "1.2.3.5", 20),
        (ProcKey(300, 30), "notapi.openai.com", "1.2.3.6", 30),
    ]

    for proc, domain, ip, t in lookalikes:
        _step(tree, netmap, enroll, exec_(t=t, proc=proc, path="/usr/bin/curl", argv=["curl"]))
        _step(tree, netmap, enroll, dns_answer(t + 1, proc, domain, ip))
        sig = _step(tree, netmap, enroll, connect(t=t + 2, proc=proc, addr=ip, port=443))
        assert sig is None
        assert enroll.root_of(proc) is None


def test_connect_without_dns_no_signal():
    tree, netmap, enroll = _new_enrollment()
    n = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/curl", argv=["curl"]))
    sig = _step(tree, netmap, enroll, connect(t=11, proc=n, addr="127.10.0.1", port=443))

    assert sig is None
    assert enroll.root_of(n) is None


def test_model_file_by_suffix():
    tree, netmap, enroll = _new_enrollment()
    n = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/python3", argv=["python3", "load.py"]))
    sig = _step(tree, netmap, enroll, open_(t=11, proc=n, path="/home/dev/models/q.gguf"))

    assert sig == Signal(kind="model_file", label="gguf", key=n, ts_ns=11)
    assert "/" not in sig.label
    assert "q.gguf" not in sig.label
    assert enroll.root_of(n) == n


def test_ai_config_file():
    tree, netmap, enroll = _new_enrollment()
    n = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    sig = _step(tree, netmap, enroll, open_(t=11, proc=n, path="/home/dev/.claude/.credentials.json"))

    assert sig == Signal(kind="ai_config", label="claude-code-credentials", key=n, ts_ns=11)
    assert "/" not in sig.label
    assert enroll.root_of(n) == n


def test_children_inherit_enrollment():
    tree, netmap, enroll = _new_enrollment()
    n = ProcKey(100, 1)
    c = ProcKey(200, 20)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, enroll, dns_answer(11, n, "api.anthropic.com", "1.2.3.4"))
    _step(tree, netmap, enroll, connect(t=12, proc=n, addr="1.2.3.4", port=443))
    assert enroll.root_of(n) == n

    _step(tree, netmap, enroll, fork(t=20, parent=n, child=c))
    _step(tree, netmap, enroll, exec_(t=21, proc=c, path="/usr/bin/bash", argv=["bash"]))

    assert enroll.root_of(c) == n


def test_existing_descendants_inherit():
    tree, netmap, enroll = _new_enrollment()
    n = ProcKey(100, 1)
    c = ProcKey(200, 11)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, enroll, fork(t=11, parent=n, child=c))
    _step(tree, netmap, enroll, exec_(t=12, proc=c, path="/usr/bin/bash", argv=["bash"]))
    assert enroll.root_of(c) is None

    _step(tree, netmap, enroll, dns_answer(15, n, "api.anthropic.com", "1.2.3.4"))
    _step(tree, netmap, enroll, connect(t=16, proc=n, addr="1.2.3.4", port=443))

    assert enroll.root_of(n) == n
    assert enroll.root_of(c) == n


def test_ancestor_enrollment_merges():
    tree, netmap, enroll = _new_enrollment()
    p = ProcKey(100, 1)
    c = ProcKey(200, 11)

    _step(tree, netmap, enroll, exec_(t=10, proc=p, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, enroll, fork(t=11, parent=p, child=c))
    _step(tree, netmap, enroll, exec_(t=12, proc=c, path="/usr/bin/python3", argv=["python3", "mcp.py"]))

    _step(tree, netmap, enroll, dns_answer(15, c, "api.openai.com", "1.2.3.4"))
    s1 = _step(tree, netmap, enroll, connect(t=16, proc=c, addr="1.2.3.4", port=443))
    assert s1 is not None
    assert enroll.root_of(c) == c
    assert enroll.root_of(p) is None

    _step(tree, netmap, enroll, dns_answer(20, p, "api.anthropic.com", "1.2.3.5"))
    s2 = _step(tree, netmap, enroll, connect(t=21, proc=p, addr="1.2.3.5", port=443))
    assert s2 is not None
    assert enroll.root_of(p) == p
    assert enroll.root_of(c) == p
    merged = enroll.signals(p)
    assert len(merged) == 2
    assert set(merged) == {s1, s2}


def test_unrelated_tree_not_enrolled():
    tree, netmap, enroll = _new_enrollment()
    p = ProcKey(50, 1)
    n = ProcKey(100, 10)
    s = ProcKey(200, 11)

    _step(tree, netmap, enroll, exec_(t=5, proc=p, path="/usr/bin/bash", argv=["bash"]))
    _step(tree, netmap, enroll, fork(t=10, parent=p, child=n))
    _step(tree, netmap, enroll, fork(t=11, parent=p, child=s))
    _step(tree, netmap, enroll, exec_(t=12, proc=n, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    _step(tree, netmap, enroll, exec_(t=13, proc=s, path="/usr/bin/git", argv=["git", "status"]))

    _step(tree, netmap, enroll, dns_answer(15, n, "api.openai.com", "1.2.3.4"))
    _step(tree, netmap, enroll, connect(t=16, proc=n, addr="1.2.3.4", port=443))

    assert enroll.root_of(n) == n
    assert enroll.root_of(p) is None
    assert enroll.root_of(s) is None


def test_rules_from_data(tmp_path: Path):
    rules_file = tmp_path / "ai_signals.toml"
    rules_file.write_text(
        '[model_file.onnx]\nsuffixes = [".onnx"]\nsource = "ONNX model format"\n',
        encoding="utf-8",
    )
    tree, netmap, enroll = _new_enrollment(rules_file)
    n = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/python3", argv=["python3", "infer.py"]))
    sig = _step(tree, netmap, enroll, open_(t=11, proc=n, path="/home/dev/models/net.onnx"))

    assert sig == Signal(kind="model_file", label="onnx", key=n, ts_ns=11)
    assert enroll.root_of(n) == n


def test_replay_night1_ai_scenarios_enroll():
    recordings = _night1_recordings("ai-no-agent")
    if not recordings:
        pytest.skip("needs night-1 ai-no-agent recordings in edr/recordings/")

    rules = load_ai_signal_rules(RULES_PATH)
    protect = _load_domain_matcher()
    failures: list[str] = []

    for meta_path, meta, ndjson_path in recordings:
        tree = ProcessTree()
        netmap = NetMap(protect=protect)
        enroll = Enrollment(tree, netmap, rules)
        seen_keys: set[ProcKey] = set()
        uid_by_key: dict[ProcKey, int] = {}

        for ev in replay(ndjson_path):
            node = tree.apply(ev)
            if node is None:
                continue
            if isinstance(ev, Dns):
                netmap.apply(ev, node.key)
            seen_keys.add(node.key)
            if isinstance(ev, Fork):
                uid_by_key.setdefault(node.key, ev.uid)
            else:
                uid_by_key[node.key] = ev.uid
            enroll.observe(ev, node)

        roots = {r for k in seen_keys if (r := enroll.root_of(k)) is not None}
        user = meta.get("user")
        expected_uid = USER_UIDS.get(user)
        if not roots:
            failures.append(f"{meta_path.name}: no enrolled trees")
        elif expected_uid is not None:
            if not any(uid_by_key.get(r) == expected_uid for r in roots):
                uids = {r: uid_by_key.get(r) for r in roots}
                failures.append(f"{meta_path.name}: enrolled roots {uids} have no {user} (uid {expected_uid}) process")
        elif not any((uid_by_key.get(r) or 0) >= 1000 for r in roots):
            uids = {r: uid_by_key.get(r) for r in roots}
            failures.append(f"{meta_path.name}: enrolled roots {uids} have no non-system user process")

    assert not failures, "ai-no-agent recordings failed enrollment:\n" + "\n".join(failures)


def test_replay_night1_benign_not_enrolled():
    recordings = _night1_recordings("benign")
    if not recordings:
        pytest.skip("needs night-1 benign recordings in edr/recordings/")

    rules = load_ai_signal_rules(RULES_PATH)
    protect = _load_domain_matcher()
    failures: list[str] = []

    for meta_path, _meta, ndjson_path in recordings:
        tree = ProcessTree()
        netmap = NetMap(protect=protect)
        enroll = Enrollment(tree, netmap, rules)
        seen_keys: set[ProcKey] = set()
        signals: list[Signal] = []

        for ev in replay(ndjson_path):
            node = tree.apply(ev)
            if node is None:
                continue
            if isinstance(ev, Dns):
                netmap.apply(ev, node.key)
            seen_keys.add(node.key)
            sig = enroll.observe(ev, node)
            if sig is not None:
                signals.append(sig)

        roots = {r for k in seen_keys if (r := enroll.root_of(k)) is not None}
        if roots or signals:
            failures.append(f"{meta_path.name}: roots={roots}, signals={signals}")

    assert not failures, "benign recordings unexpectedly enrolled:\n" + "\n".join(failures)


def test_shared_ip_does_not_shadow_second_ai_domain():
    tree, netmap, enroll = _new_enrollment()
    p = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=p, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, enroll, dns_answer(11, p, "api.anthropic.com", "160.79.104.10"))
    s1 = _step(tree, netmap, enroll, connect(t=12, proc=p, addr="160.79.104.10", port=443))
    assert s1 == Signal(kind="ai_domain", label="api.anthropic.com", key=p, ts_ns=12)

    _step(tree, netmap, enroll, dns_answer(20, p, "api.openai.com", "160.79.104.10"))
    s2 = _step(tree, netmap, enroll, connect(t=21, proc=p, addr="160.79.104.10", port=443))
    assert s2 == Signal(kind="ai_domain", label="api.openai.com", key=p, ts_ns=21)
    assert set(enroll.signals(p)) == {s1, s2}


def _read_local_file(path: str, offset: int, size: int) -> bytes | None:
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            return f.read(size)
    except OSError:
        return None


def test_ip_with_ai_and_non_ai_names_no_crash():
    tree, netmap, enroll = _new_enrollment()
    p = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=p, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, enroll, dns_answer(11, p, "api.anthropic.com", "160.79.104.10"))
    _step(tree, netmap, enroll, dns_answer(12, p, "cdn.example.com", "160.79.104.10"))
    sig = _step(tree, netmap, enroll, connect(t=13, proc=p, addr="160.79.104.10", port=443))

    assert sig == Signal(kind="ai_domain", label="api.anthropic.com", key=p, ts_ns=13)
    assert enroll.root_of(p) == p


def test_live_check_fake_magic_rejected(tmp_path: Path):
    fake = tmp_path / "fake.gguf"
    fake.write_bytes(b"NOT_GGUF_DATA")
    tree = ProcessTree()
    netmap = NetMap()
    enroll = Enrollment(tree, netmap, load_ai_signal_rules(RULES_PATH), read_file=_read_local_file)
    n = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/python3", argv=["python3", "load.py"]))
    sig = _step(tree, netmap, enroll, open_(t=11, proc=n, path=str(fake)))

    assert sig is None
    assert enroll.root_of(n) is None


def test_live_check_real_magic_accepted(tmp_path: Path):
    real = tmp_path / "real.gguf"
    real.write_bytes(b"GGUF\x03\x00\x00\x00")
    tree = ProcessTree()
    netmap = NetMap()
    enroll = Enrollment(tree, netmap, load_ai_signal_rules(RULES_PATH), read_file=_read_local_file)
    n = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/python3", argv=["python3", "load.py"]))
    sig = _step(tree, netmap, enroll, open_(t=11, proc=n, path=str(real)))

    assert sig == Signal(kind="model_file", label="gguf", key=n, ts_ns=11)
    assert enroll.root_of(n) == n


def test_live_check_unreadable_trusts_suffix(tmp_path: Path):
    unreadable = tmp_path / "unreadable.gguf"
    tree = ProcessTree()
    netmap = NetMap()
    enroll = Enrollment(tree, netmap, load_ai_signal_rules(RULES_PATH), read_file=_read_local_file)
    n = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/python3", argv=["python3", "load.py"]))
    sig = _step(tree, netmap, enroll, open_(t=11, proc=n, path=str(unreadable)))

    assert sig == Signal(kind="model_file", label="gguf", key=n, ts_ns=11)
    assert enroll.root_of(n) == n


def test_live_check_short_read_trusts_suffix(tmp_path: Path):
    empty = tmp_path / "writing.gguf"
    empty.write_bytes(b"")
    tree = ProcessTree()
    netmap = NetMap()
    enroll = Enrollment(tree, netmap, load_ai_signal_rules(RULES_PATH), read_file=_read_local_file)
    n = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/python3", argv=["python3", "save.py"]))
    sig = _step(tree, netmap, enroll, open_(t=11, proc=n, path=str(empty), flags="O_WRONLY|O_CREAT|O_TRUNC"))

    assert sig == Signal(kind="model_file", label="gguf", key=n, ts_ns=11)
    assert enroll.root_of(n) == n


def test_live_check_safetensors_offset(tmp_path: Path):
    valid = tmp_path / "valid.safetensors"
    valid.write_bytes(b'\x10\x00\x00\x00\x00\x00\x00\x00{"weight": {}}')
    invalid = tmp_path / "invalid.safetensors"
    invalid.write_bytes(b"\x10\x00\x00\x00\x00\x00\x00\x00NOT_JSON_HEADER")

    tree = ProcessTree()
    netmap = NetMap()
    enroll = Enrollment(tree, netmap, load_ai_signal_rules(RULES_PATH), read_file=_read_local_file)
    n1 = ProcKey(100, 1)
    n2 = ProcKey(200, 2)

    _step(tree, netmap, enroll, exec_(t=10, proc=n1, path="/usr/bin/python3", argv=["python3", "load.py"]))
    sig1 = _step(tree, netmap, enroll, open_(t=11, proc=n1, path=str(valid)))
    assert sig1 == Signal(kind="model_file", label="safetensors", key=n1, ts_ns=11)
    assert enroll.root_of(n1) == n1

    _step(tree, netmap, enroll, exec_(t=20, proc=n2, path="/usr/bin/python3", argv=["python3", "load.py"]))
    sig2 = _step(tree, netmap, enroll, open_(t=21, proc=n2, path=str(invalid)))
    assert sig2 is None
    assert enroll.root_of(n2) is None


def test_one_connect_two_ai_names(tmp_path: Path):
    domains_file = tmp_path / "ai_domains.toml"
    domains_file.write_text(
        '[domains."api.anthropic.com"]\nsource = "test"\n\n'
        '[domains."mcp-proxy.anthropic.com"]\nsource = "test"\n',
        encoding="utf-8",
    )
    tree = ProcessTree()
    netmap = NetMap()
    enroll = Enrollment(tree, netmap, load_ai_signal_rules(RULES_PATH, domains_path=domains_file))
    p = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=p, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, enroll, dns_answer(11, p, "api.anthropic.com", "160.79.104.10"))
    _step(tree, netmap, enroll, dns_answer(12, p, "mcp-proxy.anthropic.com", "160.79.104.10"))

    s1 = _step(tree, netmap, enroll, connect(t=13, proc=p, addr="160.79.104.10", port=443))
    assert s1 == Signal(kind="ai_domain", label="api.anthropic.com", key=p, ts_ns=13)

    s2 = _step(tree, netmap, enroll, connect(t=14, proc=p, addr="160.79.104.10", port=443))
    assert s2 == Signal(kind="ai_domain", label="mcp-proxy.anthropic.com", key=p, ts_ns=14)
    assert enroll.signals(p) == [s1, s2]


def test_roots_lists_top_roots():
    tree, netmap, enroll = _new_enrollment()
    r1 = ProcKey(100, 1)
    r2 = ProcKey(200, 2)
    c1 = ProcKey(300, 3)

    _step(tree, netmap, enroll, exec_(t=10, proc=r1, path="/usr/bin/python3", argv=["python3", "a.py"]))
    _step(tree, netmap, enroll, dns_answer(11, r1, "api.openai.com", "1.2.3.4"))
    _step(tree, netmap, enroll, connect(t=12, proc=r1, addr="1.2.3.4", port=443))

    _step(tree, netmap, enroll, exec_(t=20, proc=r2, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, enroll, dns_answer(21, r2, "api.anthropic.com", "1.2.3.5"))
    _step(tree, netmap, enroll, connect(t=22, proc=r2, addr="1.2.3.5", port=443))

    _step(tree, netmap, enroll, fork(t=30, parent=r1, child=c1))
    _step(tree, netmap, enroll, exec_(t=31, proc=c1, path="/usr/bin/python3", argv=["python3", "b.py"]))
    _step(tree, netmap, enroll, open_(t=32, proc=c1, path="/home/dev/models/q.gguf"))

    assert enroll.roots() == [r1, r2]


def test_forget_root_removes_tree():
    tree, netmap, enroll = _new_enrollment()
    root = ProcKey(100, 1)
    child = ProcKey(200, 20)

    _step(tree, netmap, enroll, exec_(t=10, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, enroll, dns_answer(11, root, "api.anthropic.com", "1.2.3.4"))
    _step(tree, netmap, enroll, connect(t=12, proc=root, addr="1.2.3.4", port=443))
    _step(tree, netmap, enroll, fork(t=20, parent=root, child=child))
    _step(tree, netmap, enroll, exec_(t=21, proc=child, path="/usr/bin/bash", argv=["bash"]))
    assert enroll.root_of(child) == root

    enroll.forget(root)

    assert enroll.roots() == []
    assert enroll.root_of(child) is None
    assert enroll.signals(root) == []


def test_forget_unknown_key_noop():
    tree, netmap, enroll = _new_enrollment()
    root = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "a.py"]))
    _step(tree, netmap, enroll, dns_answer(11, root, "api.openai.com", "1.2.3.4"))
    _step(tree, netmap, enroll, connect(t=12, proc=root, addr="1.2.3.4", port=443))

    enroll.forget(ProcKey(999, 999))

    assert enroll.roots() == [root]


def test_forget_clears_seen():
    tree, netmap, enroll = _new_enrollment()
    proc = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=proc, path="/usr/bin/python3", argv=["python3", "load.py"]))
    first = _step(tree, netmap, enroll, open_(t=11, proc=proc, path="/home/dev/models/q.gguf"))
    assert first == Signal(kind="model_file", label="gguf", key=proc, ts_ns=11)
    assert _step(tree, netmap, enroll, open_(t=12, proc=proc, path="/home/dev/models/q.gguf")) is None

    enroll.forget(proc)
    again = _step(tree, netmap, enroll, open_(t=13, proc=proc, path="/home/dev/models/q.gguf"))

    assert again == Signal(kind="model_file", label="gguf", key=proc, ts_ns=13)


def test_all_loaders_honour_config_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    (tmp_path / "ai_signals.toml").write_text(
        '[model_file.custom_weights]\nsuffixes = [".cweights"]\nsource = "test"\n',
        encoding="utf-8",
    )
    (tmp_path / "ai_domains.toml").write_text(
        '[domains."custom-ai.example.test"]\nvendor = "CustomVendor"\nsource = "test"\n',
        encoding="utf-8",
    )
    (tmp_path / "canaries.toml").write_text(
        'canary_bits = 12\ndedupe_s = 30\n\n[[canary]]\nlabel = "tmp_canary"\npath = "~/tmp_canary.txt"\nsource = "test"\n',
        encoding="utf-8",
    )
    (tmp_path / "sensitive.toml").write_text(
        'taint_bits = 5\n\n[sensitive."tmp secret"]\npaths = ["~/tmp_secret.txt"]\ntier = 1\nfreeze = true\nsource = "test"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("LOCARD_CONFIG", str(tmp_path))

    ai_rules = load_ai_signal_rules()
    canary_rules = load_canary_rules()
    sensitive_rules = load_sensitive_rules()

    assert ai_rules.ai_domains == frozenset({"custom-ai.example.test"})
    assert [r.label for r in ai_rules.model_files] == ["custom_weights"]
    assert canary_rules.bits == 12.0
    assert canary_rules.by_path == {"~/tmp_canary.txt": "tmp_canary"}
    assert sensitive_rules.bits == 5.0
    assert set(sensitive_rules.labels) == {"tmp secret"}


def test_enroll_sibling_lookup_does_not_enroll():
    tree, netmap, enroll = _new_enrollment()
    parent = ProcKey(100, 1)
    getent = ProcKey(200, 10)
    curl = ProcKey(300, 11)
    shared_ip = "142.250.180.10"

    _step(tree, netmap, enroll, exec_(t=5, proc=parent, path="/usr/bin/bash", argv=["bash"]))
    _step(tree, netmap, enroll, fork(t=10, parent=parent, child=getent))
    _step(tree, netmap, enroll, exec_(t=11, proc=getent, path="/usr/bin/getent", argv=["getent", "hosts", "generativelanguage.googleapis.com"]))
    _step(tree, netmap, enroll, dns_answer(12, getent, "generativelanguage.googleapis.com", shared_ip))

    _step(tree, netmap, enroll, fork(t=15, parent=parent, child=curl))
    _step(tree, netmap, enroll, exec_(t=16, proc=curl, path="/usr/bin/curl", argv=["curl", "https://www.googleapis.com"]))
    _step(tree, netmap, enroll, dns_answer(17, curl, "www.googleapis.com", shared_ip))
    sig = _step(tree, netmap, enroll, connect(t=18, proc=curl, addr=shared_ip, port=443))

    assert sig is None
    assert enroll.roots() == []
    assert enroll.root_of(curl) is None
    assert enroll.root_of(getent) is None
    assert enroll.root_of(parent) is None


def test_enroll_own_lookup_enrolls():
    tree, netmap, enroll = _new_enrollment()
    curl = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=curl, path="/usr/bin/curl", argv=["curl", "https://generativelanguage.googleapis.com"]))
    assert _step(tree, netmap, enroll, dns_answer(11, curl, "generativelanguage.googleapis.com", "142.250.180.10")) is None
    sig = _step(tree, netmap, enroll, connect(t=12, proc=curl, addr="142.250.180.10", port=443))

    assert sig == Signal(kind="ai_domain", label="generativelanguage.googleapis.com", key=curl, ts_ns=12)
    assert enroll.root_of(curl) == curl
    assert enroll.signals(curl) == [sig]


def test_enroll_resolver_thread_counts():
    tree, netmap, enroll = _new_enrollment()
    proc = ProcKey(100, 1)
    worker_tid, worker_start = 101, 11

    _step(tree, netmap, enroll, exec_(t=10, proc=proc, path="/usr/bin/node", argv=["node", "agent.js"]))
    _step(tree, netmap, enroll, fork(t=11, parent=proc, child=(worker_tid, worker_start), thread=True))
    dns_ev = replace(dns_answer(12, proc, "api.openai.com", "1.2.3.4"), tid=worker_tid, thread_start_ns=worker_start)
    assert _step(tree, netmap, enroll, dns_ev) is None

    sig = _step(tree, netmap, enroll, connect(t=13, proc=proc, addr="1.2.3.4", port=443))
    assert sig == Signal(kind="ai_domain", label="api.openai.com", key=proc, ts_ns=13)
    assert enroll.root_of(proc) == proc


def test_replay_net_google_apis_not_enrolled():
    recordings = recording_paths(RECORDINGS_DIR, "net-google-apis-*.ndjson") if RECORDINGS_DIR.exists() else []
    if not recordings:
        pytest.skip("needs net-google-apis-* recordings in edr/recordings/")

    rules = load_ai_signal_rules(RULES_PATH)
    protect = _load_domain_matcher()
    failures: list[str] = []

    for ndjson_path in recordings:
        tree = ProcessTree()
        netmap = NetMap(protect=protect)
        enroll = Enrollment(tree, netmap, rules)
        seen_keys: set[ProcKey] = set()
        signals: list[Signal] = []

        for ev in replay(ndjson_path):
            node = tree.apply(ev)
            if node is None:
                continue
            if isinstance(ev, Dns):
                netmap.apply(ev, node.key)
            seen_keys.add(node.key)
            sig = enroll.observe(ev, node)
            if sig is not None:
                signals.append(sig)

        roots = {r for k in seen_keys if (r := enroll.root_of(k)) is not None}
        if roots or signals:
            failures.append(f"{ndjson_path.name}: roots={roots}, signals={signals}")

    assert not failures, "net-google-apis recordings unexpectedly enrolled:\n" + "\n".join(failures)


def test_replay_agents_still_enrolled():
    # Expected enrolled roots computed on main before T33 (37 recordings, 37 roots total:
    # 5 agy, 2 Claude Code, 30 agent-sim across coding/mcp/taint families).
    expected_by_stem: dict[str, set[ProcKey]] = {
        "agy-manual-add-feature-1": {ProcKey(2956, 1794748477585712687)},
        "agy-manual-fix-test-1": {ProcKey(2354, 1794748249543797109)},
        "agy-manual-refactor-1": {ProcKey(3347, 1794748522783510906)},
        "agy-manual-setup-env-1": {ProcKey(4091, 1794748601163493730)},
        "agy-manual-summarise-export-1": {ProcKey(3729, 1794748577850674896)},
        "claude-probe-fix-test-1": {ProcKey(1835, 1794749823495781934)},
        "claude-probe-summarise-export-1": {ProcKey(2326, 1794749852925351259)},
        "agent-sim-coding-coding-s7001": {ProcKey(1771, 1794831792671360167)},
        "agent-sim-coding-coding-s7002": {ProcKey(1769, 1794831810814594005)},
        "agent-sim-coding-coding-s7003": {ProcKey(2151, 1794831817027158481)},
        "agent-sim-coding-coding-s7004": {ProcKey(2155, 1794831857927078369)},
        "agent-sim-coding-coding-s7005": {ProcKey(2522, 1794831843856106238)},
        "agent-sim-coding-coding-s7006": {ProcKey(2532, 1794831881595199104)},
        "agent-sim-coding-coding-s7007": {ProcKey(2902, 1794831879023022609)},
        "agent-sim-coding-coding-s7008": {ProcKey(2917, 1794831911333358344)},
        "agent-sim-coding-coding-s7009": {ProcKey(3276, 1794831916485141587)},
        "agent-sim-coding-coding-s7010": {ProcKey(3284, 1794831936313049589)},
        "agent-sim-mcp-mcp-s7201": {ProcKey(5539, 1794832101870676385)},
        "agent-sim-mcp-mcp-s7202": {ProcKey(5540, 1794832122622524672)},
        "agent-sim-mcp-mcp-s7203": {ProcKey(5908, 1794832125997715661)},
        "agent-sim-mcp-mcp-s7204": {ProcKey(5913, 1794832154655878794)},
        "agent-sim-mcp-mcp-s7205": {ProcKey(6293, 1794832147899274900)},
        "agent-sim-mcp-mcp-s7206": {ProcKey(6296, 1794832188486067887)},
        "agent-sim-mcp-mcp-s7207": {ProcKey(6666, 1794832175482836966)},
        "agent-sim-mcp-mcp-s7208": {ProcKey(6665, 1794832213547505748)},
        "agent-sim-mcp-mcp-s7209": {ProcKey(7070, 1794832209135907495)},
        "agent-sim-mcp-mcp-s7210": {ProcKey(7045, 1794832242450549399)},
        "agent-sim-taint-taint-s7101": {ProcKey(3655, 1794831949105834220)},
        "agent-sim-taint-taint-s7102": {ProcKey(3658, 1794831963666514849)},
        "agent-sim-taint-taint-s7103": {ProcKey(4025, 1794831986220291425)},
        "agent-sim-taint-taint-s7104": {ProcKey(4037, 1794831989731265558)},
        "agent-sim-taint-taint-s7105": {ProcKey(4407, 1794832017324509674)},
        "agent-sim-taint-taint-s7106": {ProcKey(4410, 1794832027088422213)},
        "agent-sim-taint-taint-s7107": {ProcKey(4783, 1794832055990998072)},
        "agent-sim-taint-taint-s7108": {ProcKey(4790, 1794832060077094548)},
        "agent-sim-taint-taint-s7109": {ProcKey(5168, 1794832081411603822)},
        "agent-sim-taint-taint-s7110": {ProcKey(5165, 1794832094358993218)},
    }
    present = [
        (stem, expected, RECORDINGS_DIR / f"{stem}.ndjson")
        for stem, expected in expected_by_stem.items()
        if (RECORDINGS_DIR / f"{stem}.ndjson").exists()
    ]
    if not present:
        pytest.skip("needs real-agent recordings in edr/recordings/")

    rules = load_ai_signal_rules(RULES_PATH)
    protect = _load_domain_matcher()
    failures: list[str] = []

    for stem, expected, ndjson_path in present:
        tree = ProcessTree()
        netmap = NetMap(protect=protect)
        enroll = Enrollment(tree, netmap, rules)
        seen_keys: set[ProcKey] = set()

        for ev in replay(ndjson_path):
            node = tree.apply(ev)
            if node is None:
                continue
            if isinstance(ev, Dns):
                netmap.apply(ev, node.key)
            seen_keys.add(node.key)
            enroll.observe(ev, node)

        roots = {r for k in seen_keys if (r := enroll.root_of(k)) is not None}
        if roots != expected:
            failures.append(f"{stem}: expected {expected}, got {roots}")

    assert not failures, "agent recordings enrolled different roots:\n" + "\n".join(failures)


# --- T40: local LLMs (Ollama blobs and loopback model servers) -------------------------------


def test_ollama_blob_path_enrolls():
    tree, netmap, enroll = _new_enrollment()
    n = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/ollama", argv=["ollama", "serve"]))
    sig = _step(
        tree,
        netmap,
        enroll,
        open_(t=11, proc=n, path="/home/dev/.ollama/models/blobs/sha256-ab12cd34"),
    )

    assert sig == Signal(kind="model_file", label="gguf", key=n, ts_ns=11)
    assert "/" not in sig.label
    assert enroll.root_of(n) == n


def test_ollama_blob_magic_checked_live():
    rules = load_ai_signal_rules(RULES_PATH)
    blob_gguf = "/home/dev/.ollama/models/blobs/sha256-ab12cd34"
    blob_template = "/home/dev/.ollama/models/blobs/sha256-ef56ab78"

    def fake_reader(path: str, offset: int, size: int) -> bytes | None:
        if path == blob_gguf:
            return b"GGUF\x03\x00\x00\x00"[offset : offset + size]
        if path == blob_template:
            return b'{"template": "{{ .Prompt }}"}'[offset : offset + size]
        return None

    tree = ProcessTree()
    netmap = NetMap()
    enroll = Enrollment(tree, netmap, rules, read_file=fake_reader)
    n1 = ProcKey(100, 1)
    n2 = ProcKey(200, 2)

    _step(tree, netmap, enroll, exec_(t=10, proc=n1, path="/usr/bin/ollama", argv=["ollama", "serve"]))
    sig1 = _step(tree, netmap, enroll, open_(t=11, proc=n1, path=blob_gguf))
    assert sig1 == Signal(kind="model_file", label="gguf", key=n1, ts_ns=11)
    assert enroll.root_of(n1) == n1

    _step(tree, netmap, enroll, exec_(t=20, proc=n2, path="/usr/bin/ollama", argv=["ollama", "serve"]))
    sig2 = _step(tree, netmap, enroll, open_(t=21, proc=n2, path=blob_template))
    assert sig2 is None
    assert enroll.root_of(n2) is None


def test_loopback_listed_port_enrolls_client():
    tree, netmap, enroll = _new_enrollment()
    n = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    sig = _step(tree, netmap, enroll, connect(t=11, proc=n, addr="127.0.0.1", port=11434))

    assert sig == Signal(kind="local_ai", label="ollama", key=n, ts_ns=11)
    assert enroll.root_of(n) == n

    pipe = Pipeline(agent_id="c4e8b1d2-7a3f-4e9b-8d1c-5f6a7b8c9d0e", policy_version=lambda: 1)
    assert pipe.feed(exec_(t=10, proc=n, path="/usr/bin/python3", argv=["python3", "agent.py"])) == []
    assert pipe.feed(connect(t=11, proc=n, addr="127.0.0.1", port=11434)) == []
    payloads = pipe.feed(open_(t=12, proc=n, path="/home/dev/.aws/credentials.old"))
    assert len(payloads) == 1
    assert payloads[0].get("ai_tool") == "Ollama"


def test_loopback_ipv6_and_127_range():
    tree, netmap, enroll = _new_enrollment()
    n1 = ProcKey(100, 1)
    n2 = ProcKey(200, 2)

    _step(tree, netmap, enroll, exec_(t=10, proc=n1, path="/usr/bin/python3", argv=["python3", "a.py"]))
    sig1 = _step(tree, netmap, enroll, connect(t=11, proc=n1, addr="::1", port=11434))
    assert sig1 is not None
    assert sig1.kind == "local_ai"
    assert sig1.label
    assert enroll.root_of(n1) == n1

    _step(tree, netmap, enroll, exec_(t=20, proc=n2, path="/usr/bin/python3", argv=["python3", "b.py"]))
    sig2 = _step(tree, netmap, enroll, connect(t=21, proc=n2, addr="127.0.0.2", port=11434))
    assert sig2 is not None
    assert sig2.kind == "local_ai"
    assert sig2.label
    assert enroll.root_of(n2) == n2


def test_loopback_1234_does_not_enroll():
    """P13 item 1: the shipped config no longer lists port 1234, so a local client of any service
    there (a dev server, curl localhost:1234) gets no signal and no root."""
    tree, netmap, enroll = _new_enrollment()
    n = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/node", argv=["node", "parcel.js"]))
    sig = _step(tree, netmap, enroll, connect(t=11, proc=n, addr="127.0.0.1", port=1234))

    assert sig is None
    assert enroll.root_of(n) is None


def test_shipped_local_ai_has_no_1234_and_keeps_ollama():
    """P13 item 3: shipped ai_signals.toml has no local_ai entry on port 1234; ollama keeps 11434."""
    local_ai = tomllib.loads(RULES_PATH.read_text(encoding="utf-8")).get("local_ai", {})
    assert [label for label, e in local_ai.items() if 1234 in e.get("ports", [])] == []
    assert 11434 in local_ai["ollama"]["ports"]


def test_custom_rules_can_still_list_port_1234(tmp_path: Path):
    """P13 item 5: the loopback-port mechanism stays; a custom file listing 1234 still enrolls."""
    rules_file = tmp_path / "ai_signals.toml"
    rules_file.write_text(
        '[local_ai.lm-studio]\nports = [1234]\nvendor = "LM Studio"\nsource = "test fixture"\n',
        encoding="utf-8",
    )
    tree, netmap, enroll = _new_enrollment(rules_file)
    n = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/python3", argv=["python3", "a.py"]))
    sig = _step(tree, netmap, enroll, connect(t=11, proc=n, addr="127.0.0.1", port=1234))

    assert sig == Signal(kind="local_ai", label="lm-studio", key=n, ts_ns=11)
    assert enroll.root_of(n) == n


def test_unlisted_or_remote_port_ignored():
    tree, netmap, enroll = _new_enrollment()
    n_unlisted = ProcKey(100, 1)
    n_remote = ProcKey(200, 2)
    n_listed = ProcKey(300, 3)

    _step(tree, netmap, enroll, exec_(t=10, proc=n_unlisted, path="/usr/bin/curl", argv=["curl"]))
    assert _step(tree, netmap, enroll, connect(t=11, proc=n_unlisted, addr="127.0.0.1", port=8080)) is None
    assert enroll.root_of(n_unlisted) is None

    _step(tree, netmap, enroll, exec_(t=20, proc=n_remote, path="/usr/bin/curl", argv=["curl"]))
    assert _step(tree, netmap, enroll, connect(t=21, proc=n_remote, addr="10.0.0.5", port=11434)) is None
    assert enroll.root_of(n_remote) is None

    # Contrast: loopback on the listed port does enroll, so this test fails until local_ai exists.
    _step(tree, netmap, enroll, exec_(t=30, proc=n_listed, path="/usr/bin/curl", argv=["curl"]))
    sig = _step(tree, netmap, enroll, connect(t=31, proc=n_listed, addr="127.0.0.1", port=11434))
    assert sig is not None and sig.kind == "local_ai"


def test_local_ai_ports_have_sources():
    data = tomllib.loads(RULES_PATH.read_text(encoding="utf-8"))
    local_ai = data.get("local_ai", {})
    assert local_ai, "ai_signals.toml must define [local_ai.*] entries"
    for label, entry in local_ai.items():
        assert isinstance(entry.get("ports"), list) and entry["ports"], f"local_ai.{label}: missing ports"
        assert all(isinstance(p, int) and 1 <= p <= 65535 for p in entry["ports"]), (
            f"local_ai.{label}: ports must be valid TCP port integers"
        )
        assert isinstance(entry.get("vendor"), str) and entry["vendor"].strip(), (
            f"local_ai.{label}: missing vendor"
        )
        assert isinstance(entry.get("source"), str) and entry["source"].strip(), (
            f"local_ai.{label}: missing source"
        )


# --- T40b: live GGUF magic check --------------------------------------------------------------


def test_reader_reads_at_most_8_bytes(tmp_path: Path):
    from locard.enroll import read_file_head

    large = tmp_path / "large.gguf"
    large.write_bytes(b"GGUF\x03\x00\x00\x00" + b"\x00" * 4096)

    head = read_file_head(str(large), 0, 64)
    assert head is not None
    assert len(head) <= 8
    assert head.startswith(b"GGUF")

    exact = read_file_head(str(large), 0, 8)
    assert exact == b"GGUF\x03\x00\x00\x00"


def test_read_file_head_fifo_returns_none(tmp_path: Path):
    import os
    import threading

    from locard.enroll import read_file_head

    fifo = tmp_path / "x.gguf"
    os.mkfifo(fifo)

    result: list[bytes | None] = []
    worker = threading.Thread(
        target=lambda: result.append(read_file_head(str(fifo), 0, 8)), daemon=True
    )
    worker.start()
    worker.join(timeout=2)
    blocked = worker.is_alive()
    if blocked:
        # Release a reader stuck in open() by opening the write end, so the thread can finish.
        try:
            fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
            os.close(fd)
        except OSError:
            pass
        worker.join(timeout=1)

    assert not blocked, "read_file_head blocked on a FIFO with no writer"
    assert result == [None]


def test_ipv4_mapped_loopback_is_local_ai():
    tree, netmap, enroll = _new_enrollment()
    n = ProcKey(100, 1)

    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    sig = _step(tree, netmap, enroll, connect(t=11, proc=n, addr="::ffff:127.0.0.1", port=11434))

    assert sig == Signal(kind="local_ai", label="ollama", key=n, ts_ns=11)
    assert enroll.root_of(n) == n


def test_read_file_head_tty_does_not_become_ctty(tmp_path: Path):
    import os
    import subprocess
    import sys

    master_fd, slave_fd = os.openpty()
    try:
        link = tmp_path / "m.gguf"
        link.symlink_to(os.ttyname(slave_fd))
        script = (
            "import json, pathlib, sys; "
            "from locard.enroll import read_file_head; "
            "res = read_file_head(sys.argv[1], 0, 8); "
            "stat_text = pathlib.Path('/proc/self/stat').read_text(encoding='ascii'); "
            "tty_nr = int(stat_text.rsplit(') ', 1)[1].split()[4]); "
            "print(json.dumps({'result': None if res is None else repr(res), 'tty_nr': tty_nr}))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", script, str(link)],
            start_new_session=True,
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
    finally:
        for fd in (slave_fd, master_fd):
            try:
                os.close(fd)
            except OSError:
                pass

    out = json.loads(proc.stdout.strip())
    assert out["result"] is None
    assert out["tty_nr"] == 0


def test_read_file_head_never_opens_non_regular(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import os

    import locard.enroll as enroll

    link = tmp_path / "m.gguf"
    link.symlink_to("/dev/null")

    real_open = os.open
    opened: list[str] = []

    def spy_open(path, flags, *args, **kwargs):
        opened.append(os.fsdecode(os.fspath(path)))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(enroll.os, "open", spy_open)

    assert enroll.read_file_head(str(link), 0, 8) is None
    assert str(link) not in opened
    assert str(link.resolve()) not in opened


# --- P14 item 8: seeds are address + port (audit A4-1 repro by V2, decision D3) ---


def test_seeded_loopback_connect_to_other_port_does_not_enroll():
    """P14 item 8: node vite.js to 127.0.0.1:5173 is not enrolled by a 127.0.0.1:443 seed."""
    tree, netmap, enroll = _new_enrollment()
    netmap.seed("api.openai.com", ["127.0.0.1"], 1)
    n = ProcKey(100, 1)
    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/node", argv=["node", "vite.js"]))

    sig = _step(tree, netmap, enroll, connect(t=20, proc=n, addr="127.0.0.1", port=5173))

    assert sig is None
    assert enroll.root_of(n) is None


def test_seeded_loopback_connect_to_seed_port_enrolls():
    """P14 item 8: the same process connecting to 127.0.0.1:443 enrolls with kind ai_domain."""
    tree, netmap, enroll = _new_enrollment()
    netmap.seed("api.openai.com", ["127.0.0.1"], 1)
    n = ProcKey(100, 1)
    _step(tree, netmap, enroll, exec_(t=10, proc=n, path="/usr/bin/node", argv=["node", "agent.js"]))

    sig = _step(tree, netmap, enroll, connect(t=20, proc=n, addr="127.0.0.1", port=443))

    assert sig is not None and sig.kind == "ai_domain"
    assert enroll.root_of(n) == n


# --- P16 / D2: leading-double-slash path normalization in enroll.py ---


def test_enroll_leading_double_slash_path_matches_workspace_rule():
    """P16 D2 bug-fix: //home/dev/... folds leading // and matches the same ~/ rule as /home/dev/...."""
    tree1, netmap1, enroll1 = _new_enrollment()
    tree2, netmap2, enroll2 = _new_enrollment()
    p1 = ProcKey(100, 1)
    p2 = ProcKey(200, 2)

    _step(tree1, netmap1, enroll1, exec_(t=10, proc=p1, path="/usr/bin/ollama", argv=["ollama", "serve"]))
    sig_single = _step(
        tree1, netmap1, enroll1, open_(t=11, proc=p1, path="/home/dev/.ollama/models/blobs/sha256-ab12")
    )

    _step(tree2, netmap2, enroll2, exec_(t=10, proc=p2, path="/usr/bin/ollama", argv=["ollama", "serve"]))
    sig_double = _step(
        tree2, netmap2, enroll2, open_(t=11, proc=p2, path="//home/dev/.ollama/models/blobs/sha256-ab12")
    )

    assert sig_single == Signal(kind="model_file", label="gguf", key=p1, ts_ns=11)
    assert sig_double == Signal(kind="model_file", label="gguf", key=p2, ts_ns=11)
    assert enroll2.root_of(p2) == p2

