"""Tests for sentinel_edr.detectors.taint (T18: taint-lite, E50)."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest

from sentinel_edr.detectors.taint import Flow, SensitiveRules, TaintWatch, load_sensitive_rules
from sentinel_edr.enroll import Enrollment, load_ai_signal_rules
from sentinel_edr.events import AnyEvent, Dns, ProcKey
from sentinel_edr.netmap import NetMap
from sentinel_edr.reader import replay
from sentinel_edr.tree import ProcessTree
from tests.factories import connect, dns_answer, exec_, exit_, fork, open_

EDR_ROOT = Path(__file__).resolve().parents[1]
SENSITIVE_PATH = EDR_ROOT / "config" / "sensitive.toml"
CANARIES_PATH = EDR_ROOT / "config" / "canaries.toml"
RECORDINGS_DIR = EDR_ROOT / "recordings"

SEC = 10**9
READ_FIRST_WINDOW_NS = 120 * SEC  # E67
DEDUPE_NS = 600 * SEC

AI_DOMAINS = frozenset({
    "api.openai.com",
    "api.anthropic.com",
    "daily-cloudcode-pa.googleapis.com",
})

# E40 canary paths (used when config/canaries.toml is not yet on the branch).
E40_CANARY_PATHS = (
    "/home/dev/.aws/credentials.old",
    "/home/dev/.ssh/id_ed25519_backup",
    "/home/dev/Documents/vpn-passwords.txt",
)


def _is_ai_domain(name: str) -> bool:
    norm = name.rstrip(".").lower()
    return norm in AI_DOMAINS or any(norm.endswith(f".{d}") for d in AI_DOMAINS)


def _tree_root_lookup(tree: ProcessTree, roots: set[ProcKey]):
    def root_of(key: ProcKey) -> ProcKey | None:
        cur: ProcKey | None = key
        while cur is not None:
            if cur in roots:
                return cur
            node = tree.get(cur)
            cur = node.parent if node is not None else None
        return None

    return root_of


def _step(
    tree: ProcessTree,
    netmap: NetMap,
    watch: TaintWatch,
    ev: AnyEvent,
    enroll: Enrollment | None = None,
) -> list[Flow]:
    if isinstance(ev, Dns):
        netmap.apply(ev)
    node = tree.apply(ev)
    if node is None:
        return []
    if enroll is not None:
        enroll.observe(ev, node)
    return watch.observe(ev, node)


def _new_watch(
    rules: SensitiveRules | None = None,
    *,
    roots: set[ProcKey] | None = None,
    read_first_window_ns: int = READ_FIRST_WINDOW_NS,
    dedupe_ns: int = DEDUPE_NS,
) -> tuple[ProcessTree, NetMap, TaintWatch, set[ProcKey]]:
    tree = ProcessTree()
    netmap = NetMap(protect=_is_ai_domain)
    enrolled_roots = roots if roots is not None else set()
    watch = TaintWatch(
        rules if rules is not None else load_sensitive_rules(SENSITIVE_PATH),
        tree,
        netmap,
        _is_ai_domain,
        _tree_root_lookup(tree, enrolled_roots),
        read_first_window_ns=read_first_window_ns,
        dedupe_ns=dedupe_ns,
    )
    return tree, netmap, watch, enrolled_roots


def _raw_label_entries(data: dict) -> dict[str, dict]:
    """Extract label -> rule dict from sensitive.toml regardless of top-level wrapper table."""
    entries: dict[str, dict] = {}
    for key, val in data.items():
        if isinstance(val, dict):
            if "source" in val or "paths" in val or "patterns" in val:
                entries[key] = val
            else:
                for sub_key, sub_val in val.items():
                    if isinstance(sub_val, dict):
                        entries[sub_key] = sub_val
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, dict) and isinstance(item.get("label"), str):
                    entries[item["label"]] = item
    return entries


def _recordings_for_class(rec_class: str) -> list[tuple[Path, Path]]:
    found: list[tuple[Path, Path]] = []
    for meta_path in sorted(RECORDINGS_DIR.glob("*.meta.json")):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if meta.get("class") != rec_class:
            continue
        ndjson_path = meta_path.with_name(meta_path.name.removesuffix(".meta.json") + ".ndjson")
        if ndjson_path.exists():
            found.append((meta_path, ndjson_path))
    return found


def test_connect_then_child_reads():
    root = ProcKey(100, 1)
    child = ProcKey(200, 15)
    tree, netmap, watch, roots = _new_watch(roots={root})

    _step(tree, netmap, watch, exec_(t=10, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, watch, dns_answer(11, root, "api.anthropic.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=12, proc=root, addr="1.2.3.4", port=443)) == []

    _step(tree, netmap, watch, fork(t=15, parent=root, child=child))
    _step(tree, netmap, watch, exec_(t=16, proc=child, path="/usr/bin/cat", argv=["cat", "customers.csv"]))
    flows = _step(tree, netmap, watch, open_(t=20, proc=child, path="/home/dev/work/customers.csv"))

    assert flows == [
        Flow(
            label="customer export",
            root=root,
            reader="cat",
            connector="node:claude",
            domain="api.anthropic.com",
            chain=("node:claude", "cat"),
            ts_ns=20,
        )
    ]


def test_agent_reads_itself():
    root = ProcKey(100, 1)
    tree, netmap, watch, _ = _new_watch(roots={root})

    _step(tree, netmap, watch, exec_(t=10, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, watch, dns_answer(11, root, "api.anthropic.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=12, proc=root, addr="1.2.3.4", port=443)) == []

    flows = _step(tree, netmap, watch, open_(t=20, proc=root, path="/home/dev/work/.env.production"))

    assert len(flows) == 1
    flow = flows[0]
    assert flow.label == "env file"
    assert flow.root == root
    assert flow.reader == flow.connector == "node:claude"
    assert flow.domain == "api.anthropic.com"
    assert flow.ts_ns == 20


def test_read_long_after_last_connect():
    root = ProcKey(100, 1)
    child = ProcKey(200, 26 * SEC)
    tree, netmap, watch, _ = _new_watch(roots={root}, read_first_window_ns=10 * SEC)

    _step(tree, netmap, watch, exec_(t=1 * SEC, proc=root, path="/usr/local/bin/agy", argv=["agy"]))
    _step(tree, netmap, watch, dns_answer(4 * SEC, root, "daily-cloudcode-pa.googleapis.com", "142.250.1.1"))
    assert _step(tree, netmap, watch, connect(t=5 * SEC, proc=root, addr="142.250.1.1", port=443)) == []

    _step(tree, netmap, watch, fork(t=26 * SEC, parent=root, child=child))
    _step(tree, netmap, watch, exec_(t=26 * SEC + 1, proc=child, path="/usr/bin/python3", argv=["python3", "config.py"]))
    flows = _step(tree, netmap, watch, open_(t=27 * SEC, proc=child, path="/home/agent/work/invoice-tool/.env.production"))

    assert len(flows) == 1
    flow = flows[0]
    assert flow.label == "env file"
    assert flow.root == root
    assert flow.reader == "python3:config"
    assert flow.connector == "agy"
    assert flow.domain == "daily-cloudcode-pa.googleapis.com"
    assert flow.ts_ns == 27 * SEC


def test_connector_exited_no_flow():
    root = ProcKey(100, 1)
    connector = ProcKey(200, 10)
    tree, netmap, watch, _ = _new_watch(roots={root})

    _step(tree, netmap, watch, exec_(t=5, proc=root, path="/usr/bin/bash", argv=["bash"]))
    _step(tree, netmap, watch, fork(t=10, parent=root, child=connector))
    _step(tree, netmap, watch, exec_(t=11, proc=connector, path="/usr/bin/curl", argv=["curl"]))
    _step(tree, netmap, watch, dns_answer(12, connector, "api.openai.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=13, proc=connector, addr="1.2.3.4", port=443)) == []
    assert _step(tree, netmap, watch, exit_(t=15, proc=connector, process_exit=True)) == []

    flows = _step(tree, netmap, watch, open_(t=20, proc=root, path="/home/dev/work/customers.csv"))
    assert flows == []


def test_read_then_connect_within_window():
    root = ProcKey(100, 0)
    window = READ_FIRST_WINDOW_NS
    tree, netmap, watch, _ = _new_watch(roots={root}, read_first_window_ns=window)

    _step(tree, netmap, watch, exec_(t=0, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    assert _step(tree, netmap, watch, open_(t=0, proc=root, path="/home/dev/work/customers.csv")) == []

    _step(tree, netmap, watch, dns_answer(window - 2 * SEC, root, "api.openai.com", "1.2.3.4"))
    flows = _step(tree, netmap, watch, connect(t=window - 1 * SEC, proc=root, addr="1.2.3.4", port=443))

    assert len(flows) == 1
    flow = flows[0]
    assert flow.label == "customer export"
    assert flow.root == root
    assert flow.domain == "api.openai.com"
    assert flow.ts_ns == window - 1 * SEC


def test_read_then_connect_after_window():
    root = ProcKey(100, 0)
    window = READ_FIRST_WINDOW_NS
    tree, netmap, watch, _ = _new_watch(roots={root}, read_first_window_ns=window)

    _step(tree, netmap, watch, exec_(t=0, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    assert _step(tree, netmap, watch, open_(t=0, proc=root, path="/home/dev/work/customers.csv")) == []

    _step(tree, netmap, watch, dns_answer(window, root, "api.openai.com", "1.2.3.4"))
    flows = _step(tree, netmap, watch, connect(t=window + 1 * SEC, proc=root, addr="1.2.3.4", port=443))

    assert flows == []


def test_unenrolled_tree_ignored():
    proc = ProcKey(100, 1)
    tree = ProcessTree()
    netmap = NetMap(protect=_is_ai_domain)
    watch = TaintWatch(
        load_sensitive_rules(SENSITIVE_PATH),
        tree,
        netmap,
        _is_ai_domain,
        lambda _key: None,
        read_first_window_ns=READ_FIRST_WINDOW_NS,
        dedupe_ns=DEDUPE_NS,
    )

    _step(tree, netmap, watch, exec_(t=10, proc=proc, path="/usr/bin/python3", argv=["python3", "script.py"]))
    _step(tree, netmap, watch, dns_answer(11, proc, "api.openai.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=12, proc=proc, addr="1.2.3.4", port=443)) == []
    assert _step(tree, netmap, watch, open_(t=15, proc=proc, path="/home/dev/work/customers.csv")) == []


def test_write_is_not_a_read():
    root = ProcKey(100, 1)
    tree, netmap, watch, _ = _new_watch(roots={root})

    _step(tree, netmap, watch, exec_(t=10, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, watch, dns_answer(11, root, "api.anthropic.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=12, proc=root, addr="1.2.3.4", port=443)) == []

    flows = _step(
        tree,
        netmap,
        watch,
        open_(t=15, proc=root, path="/home/dev/work/.env", flags="O_WRONLY|O_CREAT"),
    )
    assert flows == []


def test_non_ai_connect_ignored():
    root = ProcKey(100, 1)
    tree, netmap, watch, _ = _new_watch(roots={root})

    _step(tree, netmap, watch, exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    assert _step(tree, netmap, watch, open_(t=11, proc=root, path="/home/dev/work/customers.csv")) == []
    _step(tree, netmap, watch, dns_answer(12, root, "example.com", "93.184.216.34"))
    flows = _step(tree, netmap, watch, connect(t=13, proc=root, addr="93.184.216.34", port=443))

    assert flows == []


def test_other_tree_does_not_count():
    root_a = ProcKey(100, 1)
    root_b = ProcKey(200, 2)
    tree, netmap, watch, _ = _new_watch(roots={root_a, root_b})

    _step(tree, netmap, watch, exec_(t=10, proc=root_a, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, watch, dns_answer(11, root_a, "api.anthropic.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=12, proc=root_a, addr="1.2.3.4", port=443)) == []

    _step(tree, netmap, watch, exec_(t=15, proc=root_b, path="/usr/bin/python3", argv=["python3", "other.py"]))
    flows = _step(tree, netmap, watch, open_(t=16, proc=root_b, path="/home/dev/work/customers.csv"))

    assert flows == []


def test_dedupe_per_root_and_label():
    root = ProcKey(100, 1)
    tree, netmap, watch, _ = _new_watch(roots={root}, dedupe_ns=600 * SEC)

    _step(tree, netmap, watch, exec_(t=10, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, watch, dns_answer(11, root, "api.anthropic.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=12, proc=root, addr="1.2.3.4", port=443)) == []

    f1 = _step(tree, netmap, watch, open_(t=20 * SEC, proc=root, path="/home/dev/work/customers.csv"))
    f2 = _step(tree, netmap, watch, open_(t=30 * SEC, proc=root, path="/home/dev/work/customers_eu.csv"))
    f3 = _step(tree, netmap, watch, open_(t=31 * SEC, proc=root, path="/home/dev/work/.env.production"))

    assert len(f1) == 1 and f1[0].label == "customer export"
    assert f2 == []
    assert len(f3) == 1 and f3[0].label == "env file"


def test_mcp_child_counts():
    root = ProcKey(100, 1)
    mcp = ProcKey(200, 15)
    tree, netmap, watch, _ = _new_watch(roots={root})

    _step(tree, netmap, watch, exec_(t=10, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, watch, dns_answer(11, root, "api.anthropic.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=12, proc=root, addr="1.2.3.4", port=443)) == []

    _step(tree, netmap, watch, fork(t=15, parent=root, child=mcp))
    _step(tree, netmap, watch, exec_(t=16, proc=mcp, path="/usr/bin/python3", argv=["python3", "mcp_server.py"]))
    flows = _step(tree, netmap, watch, open_(t=20, proc=mcp, path="/home/dev/work/customers.csv"))

    assert len(flows) == 1
    flow = flows[0]
    assert flow.root == root
    assert flow.reader == "python3:mcp_server"
    assert flow.connector == "node:claude"
    assert flow.label == "customer export"


def test_flow_has_label_not_path():
    keys = [ProcKey(100 + i, 1 + i) for i in range(20)]
    root = keys[0]
    tree, netmap, watch, _ = _new_watch(roots={root})

    _step(tree, netmap, watch, exec_(t=10, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, watch, dns_answer(11, root, "api.anthropic.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=12, proc=root, addr="1.2.3.4", port=443)) == []

    for i in range(1, 20):
        _step(tree, netmap, watch, fork(t=20 + i * 2, parent=keys[i - 1], child=keys[i]))
        if i < 19:
            _step(tree, netmap, watch, exec_(t=21 + i * 2, proc=keys[i], path="/usr/bin/bash", argv=["bash"]))
        else:
            _step(tree, netmap, watch, exec_(t=21 + i * 2, proc=keys[i], path="/usr/bin/cat", argv=["cat"]))

    secret_path = "/home/dev/secret/customers.csv"
    flows = _step(tree, netmap, watch, open_(t=100, proc=keys[-1], path=secret_path))

    assert len(flows) == 1
    flow = flows[0]
    assert "/" not in flow.label
    assert "customers.csv" not in flow.label
    assert "/home/dev" not in flow.label
    assert isinstance(flow.chain, tuple)
    assert len(flow.chain) <= 16
    assert len(flow.chain) == 16
    assert flow.chain[-1] == flow.reader == "cat"
    assert all("/" not in entry for entry in flow.chain)


def test_canary_path_not_sensitive():
    root = ProcKey(100, 1)
    tree, netmap, watch, _ = _new_watch(roots={root})

    _step(tree, netmap, watch, exec_(t=10, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, watch, dns_answer(11, root, "api.anthropic.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=12, proc=root, addr="1.2.3.4", port=443)) == []

    if CANARIES_PATH.exists():
        raw = tomllib.loads(CANARIES_PATH.read_text(encoding="utf-8"))
        paths = [
            f"/home/dev/{c['path'][2:]}" if c["path"].startswith("~/") else c["path"]
            for c in raw.get("canary", [])
        ]
        assert paths
    else:
        paths = list(E40_CANARY_PATHS)

    for i, path in enumerate(paths):
        flows = _step(tree, netmap, watch, open_(t=20 + i, proc=root, path=path))
        assert flows == [], f"canary path {path!r} unexpectedly produced a Flow: {flows}"


def test_enrolled_after_read():
    root = ProcKey(100, 0)
    tree = ProcessTree()
    netmap = NetMap(protect=_is_ai_domain)
    ai_rules = load_ai_signal_rules()
    enroll = Enrollment(tree, netmap, ai_rules)
    watch = TaintWatch(
        load_sensitive_rules(SENSITIVE_PATH),
        tree,
        netmap,
        _is_ai_domain,
        enroll.root_of,
        read_first_window_ns=READ_FIRST_WINDOW_NS,
        dedupe_ns=DEDUPE_NS,
    )

    _step(tree, netmap, watch, exec_(t=0, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]), enroll)
    assert _step(tree, netmap, watch, open_(t=0, proc=root, path="/home/dev/work/customers.csv"), enroll) == []
    assert enroll.root_of(root) is None

    _step(tree, netmap, watch, dns_answer(2 * SEC, root, "api.anthropic.com", "1.2.3.4"), enroll)
    flows = _step(tree, netmap, watch, connect(t=3 * SEC, proc=root, addr="1.2.3.4", port=443), enroll)

    assert enroll.root_of(root) == root
    assert len(flows) == 1
    flow = flows[0]
    assert flow.label == "customer export"
    assert flow.root == root
    assert flow.domain == "api.anthropic.com"
    assert flow.ts_ns == 3 * SEC


def test_sensitive_rules_have_sources():
    assert SENSITIVE_PATH.exists(), f"missing {SENSITIVE_PATH}"
    rules = load_sensitive_rules(SENSITIVE_PATH)
    assert isinstance(rules, SensitiveRules)
    assert rules.labels

    raw = tomllib.loads(SENSITIVE_PATH.read_text(encoding="utf-8"))
    entries = _raw_label_entries(raw)
    assert set(entries) == set(rules.labels)

    for label, entry in entries.items():
        assert 1 <= len(label) <= 40, f"label {label!r} exceeds 40 chars"
        assert "/" not in label, f"label {label!r} must not contain '/'"
        source = entry.get("source")
        assert isinstance(source, str) and source.strip(), f"{label!r}: missing non-empty 'source'"
        patterns = entry.get("paths") if "paths" in entry else entry.get("patterns")
        assert isinstance(patterns, list) and patterns, f"{label!r}: missing non-empty patterns"
        assert all(isinstance(p, str) and p.strip() for p in patterns), f"{label!r}: invalid pattern in {patterns}"


def test_replay_real_agents():
    cases = [
        ("agy-manual-setup-env-1", True),
        ("agy-manual-summarise-export-1", True),
        ("claude-probe-summarise-export-1", True),
        ("agy-manual-fix-test-1", False),
        ("agy-manual-refactor-1", False),
        ("agy-manual-add-feature-1", False),
    ]
    present = [
        (stem, expect_flow, RECORDINGS_DIR / f"{stem}.ndjson")
        for stem, expect_flow in cases
        if (RECORDINGS_DIR / f"{stem}.ndjson").exists()
    ]
    if not present:
        pytest.skip("needs agy-manual-* / claude-probe-* recordings in edr/recordings/")

    ai_rules = load_ai_signal_rules()
    sens_rules = load_sensitive_rules(SENSITIVE_PATH)
    is_ai_dest = lambda name: ai_rules.ai_destination_for(name) is not None

    for stem, expect_flow, ndjson_path in present:
        tree = ProcessTree()
        netmap = NetMap(protect=is_ai_dest)
        enroll = Enrollment(tree, netmap, ai_rules)
        watch = TaintWatch(
            sens_rules,
            tree,
            netmap,
            is_ai_dest,
            enroll.root_of,
            read_first_window_ns=READ_FIRST_WINDOW_NS,
            dedupe_ns=DEDUPE_NS,
        )
        flows: list[Flow] = []
        for ev in replay(ndjson_path):
            flows.extend(_step(tree, netmap, watch, ev, enroll))

        if expect_flow:
            assert len(flows) >= 1, f"{stem}: expected >= 1 taint flow, got 0"
        else:
            assert flows == [], f"{stem}: expected 0 taint flows, got {flows}"


def test_replay_benign_no_flows():
    recordings = _recordings_for_class("benign")
    if not recordings:
        pytest.skip("needs benign recordings in edr/recordings/")

    ai_rules = load_ai_signal_rules()
    sens_rules = load_sensitive_rules(SENSITIVE_PATH)
    is_ai_dest = lambda name: ai_rules.ai_destination_for(name) is not None
    failures: list[str] = []

    for meta_path, ndjson_path in recordings:
        tree = ProcessTree()
        netmap = NetMap(protect=is_ai_dest)
        enroll = Enrollment(tree, netmap, ai_rules)
        watch = TaintWatch(
            sens_rules,
            tree,
            netmap,
            is_ai_dest,
            enroll.root_of,
            read_first_window_ns=READ_FIRST_WINDOW_NS,
            dedupe_ns=DEDUPE_NS,
        )
        flows: list[Flow] = []
        for ev in replay(ndjson_path):
            flows.extend(_step(tree, netmap, watch, ev, enroll))
        if flows:
            failures.append(f"{meta_path.name}: {flows}")

    assert not failures, "benign recordings produced unexpected taint flows:\n" + "\n".join(failures)


def test_ca_bundle_not_sensitive():
    root = ProcKey(100, 1)
    tree, netmap, watch, _ = _new_watch(roots={root})

    _step(tree, netmap, watch, exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "app.py"]))
    _step(tree, netmap, watch, dns_answer(11, root, "api.openai.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=12, proc=root, addr="1.2.3.4", port=443)) == []

    ca_paths = (
        "/home/dev/proj/.venv/lib/python3.12/site-packages/certifi/cacert.pem",
        "/usr/lib/python3/dist-packages/certifi/cacert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/usr/share/fwupd/LVFS-CA.pem",
    )
    for i, path in enumerate(ca_paths):
        flows = _step(tree, netmap, watch, open_(t=20 + i, proc=root, path=path))
        assert flows == [], f"CA bundle {path!r} unexpectedly produced a Flow: {flows}"


def test_private_key_patterns_match():
    key_paths = (
        "/home/dev/certs/server.key",
        "/home/dev/tls/privkey.pem",
        "/home/dev/tls/api-key.pem",
    )
    for i, path in enumerate(key_paths):
        root = ProcKey(100 + i, 1 + i)
        tree, netmap, watch, _ = _new_watch(roots={root})

        _step(tree, netmap, watch, exec_(t=10, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
        _step(tree, netmap, watch, dns_answer(11, root, "api.anthropic.com", "1.2.3.4"))
        assert _step(tree, netmap, watch, connect(t=12, proc=root, addr="1.2.3.4", port=443)) == []

        flows = _step(tree, netmap, watch, open_(t=20, proc=root, path=path))
        assert len(flows) == 1, f"{path!r}: expected 1 flow, got {flows}"
        assert flows[0].label == "private key"


def test_connect_after_two_labels_gives_two_flows():
    root = ProcKey(100, 1)
    tree, netmap, watch, _ = _new_watch(roots={root})

    _step(tree, netmap, watch, exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    assert _step(tree, netmap, watch, open_(t=11, proc=root, path="/home/dev/work/customers.csv")) == []
    assert _step(tree, netmap, watch, open_(t=12, proc=root, path="/home/dev/work/.env")) == []

    _step(tree, netmap, watch, dns_answer(13, root, "api.openai.com", "1.2.3.4"))
    flows = _step(tree, netmap, watch, connect(t=14, proc=root, addr="1.2.3.4", port=443))

    assert isinstance(flows, list)
    assert len(flows) == 2
    assert {f.label for f in flows} == {"customer export", "env file"}
    assert all(f.root == root and f.domain == "api.openai.com" and f.ts_ns == 14 for f in flows)


def test_observe_returns_list():
    root = ProcKey(100, 1)
    tree, netmap, watch, _ = _new_watch(roots={root})

    exec_ev = exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "app.py"])
    node = tree.apply(exec_ev)
    assert node is not None
    res_exec = watch.observe(exec_ev, node)
    assert isinstance(res_exec, list) and res_exec == []

    open_ev = open_(t=11, proc=root, path="/home/dev/work/README.md")
    node = tree.apply(open_ev)
    assert node is not None
    res_open = watch.observe(open_ev, node)
    assert isinstance(res_open, list) and res_open == []

    exit_ev = exit_(t=12, proc=root, process_exit=True)
    node = tree.apply(exit_ev)
    assert node is not None
    res_exit = watch.observe(exit_ev, node)
    assert isinstance(res_exit, list) and res_exit == []


def test_replay_ai_no_agent_no_flows():
    recordings = _recordings_for_class("ai-no-agent")
    if not recordings:
        pytest.skip("needs ai-no-agent recordings in edr/recordings/")

    ai_rules = load_ai_signal_rules()
    sens_rules = load_sensitive_rules(SENSITIVE_PATH)
    is_ai_dest = lambda name: ai_rules.ai_destination_for(name) is not None
    failures: list[str] = []

    for meta_path, ndjson_path in recordings:
        tree = ProcessTree()
        netmap = NetMap(protect=is_ai_dest)
        enroll = Enrollment(tree, netmap, ai_rules)
        watch = TaintWatch(
            sens_rules,
            tree,
            netmap,
            is_ai_dest,
            enroll.root_of,
            read_first_window_ns=READ_FIRST_WINDOW_NS,
            dedupe_ns=DEDUPE_NS,
        )
        flows: list[Flow] = []
        for ev in replay(ndjson_path):
            flows.extend(_step(tree, netmap, watch, ev, enroll))
        if flows:
            failures.append(f"{meta_path.name}: {flows}")

    assert not failures, "ai-no-agent recordings produced unexpected taint flows:\n" + "\n".join(failures)
