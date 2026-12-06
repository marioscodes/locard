"""Tests for locard.detectors.taint (T18: taint-lite, E50)."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest

from locard.detectors.taint import Flow, SensitiveRules, TaintWatch, load_sensitive_rules
from locard.enroll import Enrollment, load_ai_signal_rules
from locard.events import AnyEvent, Dns, ProcKey
from locard.netmap import NetMap
from locard.reader import replay
from locard.tree import ProcessTree
from tests.factories import connect, dns_answer, exec_, exit_, fork, open_
from tests.recordings import meta_paths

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


def _ai_destination_for(name: str) -> str | None:
    norm = name.rstrip(".").lower()
    for domain in sorted(AI_DOMAINS):
        if norm == domain or norm.endswith(f".{domain}"):
            return domain
    return None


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
    node = tree.apply(ev)
    if node is None:
        return []
    if isinstance(ev, Dns):
        netmap.apply(ev, node.key)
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
    netmap = NetMap(protect=lambda n: _ai_destination_for(n) is not None)
    enrolled_roots = roots if roots is not None else set()
    watch = TaintWatch(
        rules if rules is not None else load_sensitive_rules(SENSITIVE_PATH),
        tree,
        netmap,
        ai_destination_for=_ai_destination_for,
        root_of=_tree_root_lookup(tree, enrolled_roots),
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
    for meta_path in meta_paths(RECORDINGS_DIR, "*.meta.json"):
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
    netmap = NetMap(protect=lambda n: _ai_destination_for(n) is not None)
    watch = TaintWatch(
        load_sensitive_rules(SENSITIVE_PATH),
        tree,
        netmap,
        ai_destination_for=_ai_destination_for,
        root_of=lambda _key: None,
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
        # E84: id_ed25519_backup is excluded from taint by Pipeline (CanaryWatch.is_canary), not sensitive.toml.
        if path.endswith("/id_ed25519_backup"):
            continue
        flows = _step(tree, netmap, watch, open_(t=20 + i, proc=root, path=path))
        assert flows == [], f"canary path {path!r} unexpectedly produced a Flow: {flows}"


def test_enrolled_after_read():
    root = ProcKey(100, 0)
    tree = ProcessTree()
    netmap = NetMap(protect=lambda n: _ai_destination_for(n) is not None)
    ai_rules = load_ai_signal_rules()
    enroll = Enrollment(tree, netmap, ai_rules)
    watch = TaintWatch(
        load_sensitive_rules(SENSITIVE_PATH),
        tree,
        netmap,
        ai_destination_for=_ai_destination_for,
        root_of=enroll.root_of,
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
            ai_destination_for=ai_rules.ai_destination_for,
            root_of=enroll.root_of,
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
            ai_destination_for=ai_rules.ai_destination_for,
            root_of=enroll.root_of,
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
            ai_destination_for=ai_rules.ai_destination_for,
            root_of=enroll.root_of,
            read_first_window_ns=READ_FIRST_WINDOW_NS,
            dedupe_ns=DEDUPE_NS,
        )
        flows: list[Flow] = []
        for ev in replay(ndjson_path):
            flows.extend(_step(tree, netmap, watch, ev, enroll))
        if flows:
            failures.append(f"{meta_path.name}: {flows}")

    assert not failures, "ai-no-agent recordings produced unexpected taint flows:\n" + "\n".join(failures)


def test_deduped_read_counts_after_dedupe_expires():
    root = ProcKey(100, 1)
    tree, netmap, watch, _ = _new_watch(roots={root}, dedupe_ns=600 * SEC, read_first_window_ns=120 * SEC)

    _step(tree, netmap, watch, exec_(t=1 * SEC, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, watch, dns_answer(2 * SEC, root, "api.anthropic.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=3 * SEC, proc=root, addr="1.2.3.4", port=443)) == []

    t_first = 10 * SEC
    first = _step(tree, netmap, watch, open_(t=t_first, proc=root, path="/home/dev/work/customers.csv"))
    assert len(first) == 1
    assert first[0].label == "customer export"

    t_deduped = t_first + 9 * 60 * SEC
    assert _step(tree, netmap, watch, open_(t=t_deduped, proc=root, path="/home/dev/work/customers.csv")) == []

    t_reconnect = t_deduped + 2 * 60 * SEC
    _step(tree, netmap, watch, dns_answer(t_reconnect - SEC, root, "api.anthropic.com", "1.2.3.4"))
    flows = _step(tree, netmap, watch, connect(t=t_reconnect, proc=root, addr="1.2.3.4", port=443))
    # E164: the deduped read is remembered, so it counts once the dedupe window has expired.
    assert len(flows) == 1
    assert flows[0].label == "customer export"
    assert flows[0].domain == "api.anthropic.com"


def test_root_level_env_matches():
    root = ProcKey(100, 1)
    tree, netmap, watch, _ = _new_watch(roots={root})

    _step(tree, netmap, watch, exec_(t=10, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, watch, dns_answer(11, root, "api.anthropic.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=12, proc=root, addr="1.2.3.4", port=443)) == []

    flows = _step(tree, netmap, watch, open_(t=20, proc=root, path="/.env"))

    assert len(flows) == 1
    assert flows[0].label == "env file"


def test_flow_domain_is_canonical():
    root = ProcKey(100, 1)
    tree, netmap, watch, _ = _new_watch(roots={root})

    _step(tree, netmap, watch, exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    _step(tree, netmap, watch, dns_answer(11, root, "eu.api.openai.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=12, proc=root, addr="1.2.3.4", port=443)) == []

    flows = _step(tree, netmap, watch, open_(t=20, proc=root, path="/home/dev/work/customers.csv"))

    assert len(flows) == 1
    assert flows[0].domain == "api.openai.com"


def test_forget_root_clears_state():
    root = ProcKey(100, 1)
    new_root = ProcKey(100, 30 * SEC)
    tree, netmap, watch, _ = _new_watch(roots={root, new_root})

    _step(tree, netmap, watch, exec_(t=1 * SEC, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    # Read before connect leaves a pending read in _reads; connect also records _live_conns and _last_flow_ns.
    assert _step(tree, netmap, watch, open_(t=10 * SEC, proc=root, path="/home/dev/work/customers.csv")) == []
    _step(tree, netmap, watch, dns_answer(11 * SEC, root, "api.openai.com", "1.2.3.4"))
    initial = _step(tree, netmap, watch, connect(t=12 * SEC, proc=root, addr="1.2.3.4", port=443))
    assert len(initial) == 1

    watch.forget(root)

    # _live_conns cleared: a later sensitive read gives no flow.
    assert _step(tree, netmap, watch, open_(t=20 * SEC, proc=root, path="/home/dev/work/.env")) == []

    # _reads cleared: reconnecting fires only the post-forget read, not the pre-forget customers.csv read.
    _step(tree, netmap, watch, dns_answer(24 * SEC, root, "api.openai.com", "1.2.3.4"))
    reconnected = _step(tree, netmap, watch, connect(t=25 * SEC, proc=root, addr="1.2.3.4", port=443))
    assert [f.label for f in reconnected] == ["env file"]

    # _last_flow_ns cleared: reading customers.csv again within dedupe_ns emits a new flow.
    refired = _step(tree, netmap, watch, open_(t=26 * SEC, proc=root, path="/home/dev/work/customers.csv"))
    assert [f.label for f in refired] == ["customer export"]

    # A new tree (even reusing the same PID) reuses nothing from the forgotten tree.
    _step(tree, netmap, watch, exec_(t=30 * SEC, proc=new_root, path="/usr/bin/python3", argv=["python3", "other.py"]))
    assert _step(tree, netmap, watch, open_(t=31 * SEC, proc=new_root, path="/home/dev/work/.env")) == []


def test_canary_exclusion_removed():
    rules = load_sensitive_rules(SENSITIVE_PATH)
    excludes = [pat for rule in rules.labels.values() for pat in rule.excludes]
    assert not any("id_ed25519_backup" in pat for pat in excludes)


def test_merge_keeps_lower_process_reads():
    ancestor = ProcKey(100, 1)
    agent = ProcKey(200, 5)
    tree, netmap, watch, roots = _new_watch(roots={agent})

    _step(tree, netmap, watch, exec_(t=1 * SEC, proc=ancestor, path="/usr/bin/bash", argv=["bash"]))
    _step(tree, netmap, watch, fork(t=5 * SEC, parent=ancestor, child=agent))
    _step(tree, netmap, watch, exec_(t=6 * SEC, proc=agent, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    assert _step(tree, netmap, watch, open_(t=10 * SEC, proc=agent, path="/home/dev/work/.env")) == []

    # Simulate enrollment merge: ancestor enrolls and absorbs agent, then pipeline calls forget(agent).
    roots.discard(agent)
    roots.add(ancestor)
    watch.forget(agent)

    _step(tree, netmap, watch, dns_answer(19 * SEC, agent, "api.openai.com", "1.2.3.4"))
    flows = _step(tree, netmap, watch, connect(t=20 * SEC, proc=agent, addr="1.2.3.4", port=443))

    assert len(flows) == 1
    assert flows[0].root == ancestor
    assert flows[0].label == "env file"


def test_merge_moves_dedupe_to_new_root():
    higher = ProcKey(100, 1)
    lower = ProcKey(200, 5)
    tree, netmap, watch, roots = _new_watch(roots={lower}, dedupe_ns=600 * SEC)

    _step(tree, netmap, watch, exec_(t=1 * SEC, proc=higher, path="/usr/bin/bash", argv=["bash"]))
    _step(tree, netmap, watch, fork(t=5 * SEC, parent=higher, child=lower))
    _step(tree, netmap, watch, exec_(t=6 * SEC, proc=lower, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    _step(tree, netmap, watch, dns_answer(11 * SEC, lower, "api.openai.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=12 * SEC, proc=lower, addr="1.2.3.4", port=443)) == []

    first = _step(tree, netmap, watch, open_(t=20 * SEC, proc=lower, path="/home/dev/work/.env"))
    assert len(first) == 1
    assert first[0].root == lower
    assert first[0].label == "env file"

    # Simulate enrollment merge: higher absorbs lower, then pipeline calls forget(lower).
    roots.discard(lower)
    roots.add(higher)
    watch.forget(lower)

    # Within 10 min, the same label is read and an AI connection is made in the tree: no second flow.
    assert _step(tree, netmap, watch, open_(t=60 * SEC, proc=higher, path="/home/dev/work/.env.production")) == []
    _step(tree, netmap, watch, dns_answer(64 * SEC, higher, "api.openai.com", "1.2.3.4"))
    second = _step(tree, netmap, watch, connect(t=65 * SEC, proc=higher, addr="1.2.3.4", port=443))
    assert second == []

def test_taint_needs_own_lookup():
    root = ProcKey(100, 1)
    other = ProcKey(200, 2)
    tree, netmap, watch, _ = _new_watch(roots={root})

    _step(tree, netmap, watch, exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    _step(tree, netmap, watch, exec_(t=11, proc=other, path="/usr/bin/getent", argv=["getent", "hosts", "api.openai.com"]))
    _step(tree, netmap, watch, dns_answer(12, other, "api.openai.com", "1.2.3.4"))

    assert _step(tree, netmap, watch, open_(t=13, proc=root, path="/home/dev/work/customers.csv")) == []
    flows = _step(tree, netmap, watch, connect(t=14, proc=root, addr="1.2.3.4", port=443))

    assert flows == []


def _connected_agent(tree, netmap, watch, root):
    """An enrolled claude process connected to api.anthropic.com since t=3 s."""
    _step(tree, netmap, watch, exec_(t=1 * SEC, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    _step(tree, netmap, watch, dns_answer(2 * SEC, root, "api.anthropic.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=3 * SEC, proc=root, addr="1.2.3.4", port=443)) == []


def test_deduped_read_still_counts_for_new_destination():
    # T69 / E141. Real constants: look-back 120 s (E67), dedupe 600 s here (config has 2400 s;
    # either is longer than the 130 s gap, so the second read is deduped).
    root = ProcKey(100, 1)
    tree, netmap, watch, _ = _new_watch(roots={root})
    _connected_agent(tree, netmap, watch, root)
    path = "/home/dev/work/customers.csv"

    first = _step(tree, netmap, watch, open_(t=10 * SEC, proc=root, path=path))
    assert len(first) == 1 and first[0].domain == "api.anthropic.com"
    # 130 s later: the first read has aged out of the 120 s look-back; this one is deduped.
    assert _step(tree, netmap, watch, open_(t=140 * SEC, proc=root, path=path)) == []

    _step(tree, netmap, watch, dns_answer(140 * SEC + 1, root, "api.openai.com", "5.6.7.8"))
    flows = _step(tree, netmap, watch, connect(t=141 * SEC, proc=root, addr="5.6.7.8", port=443))

    assert len(flows) == 1
    assert flows[0].domain == "api.openai.com" and flows[0].label == "customer export"


def test_deduped_read_emits_nothing_for_same_destination():
    root = ProcKey(100, 1)
    tree, netmap, watch, _ = _new_watch(roots={root})
    _connected_agent(tree, netmap, watch, root)
    path = "/home/dev/work/customers.csv"

    assert len(_step(tree, netmap, watch, open_(t=10 * SEC, proc=root, path=path))) == 1
    assert _step(tree, netmap, watch, open_(t=140 * SEC, proc=root, path=path)) == []
    # Reconnecting to the same destination a second later must not flow either.
    _step(tree, netmap, watch, dns_answer(140 * SEC + 1, root, "api.anthropic.com", "1.2.3.4"))
    assert _step(tree, netmap, watch, connect(t=141 * SEC, proc=root, addr="1.2.3.4", port=443)) == []


def test_pending_reads_stay_bounded():
    root = ProcKey(100, 1)
    tree, netmap, watch, _ = _new_watch(roots={root})
    _connected_agent(tree, netmap, watch, root)

    n = 10_000
    step_ns = 3600 * SEC // n  # 10,000 reads spread over one hour
    times = [10 * SEC + i * step_ns for i in range(n)]
    for t in times:
        _step(tree, netmap, watch, open_(t=t, proc=root, path="/home/dev/work/customers.csv"))

    # Pruning runs on every read, so only reads inside the look-back may remain.
    # (Reads the private list: there is no public size accessor.)
    in_window = sum(1 for t in times if t >= times[-1] - READ_FIRST_WINDOW_NS)
    assert len(watch._reads) <= in_window


def test_sensitive_toml_parses_tiers_and_freeze_flags(tmp_path):
    """D6: every [sensitive.<label>] requires tier in {1, 2, 3} and bool freeze."""
    rules = load_sensitive_rules(SENSITIVE_PATH)
    for label in ("ssh key", "cloud credentials", "kube config", "private key"):
        assert rules.labels[label].tier == 1
        assert rules.labels[label].freeze is True
    for label in ("env file", "customer export"):
        assert rules.labels[label].tier == 2
        assert rules.labels[label].freeze is False

    # Missing tier is rejected
    bad_tier_missing = tmp_path / "missing_tier.toml"
    bad_tier_missing.write_text(
        '[sensitive."secret"]\npaths = ["**/.secret"]\nfreeze = false\nsource = "test"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="tier"):
        load_sensitive_rules(bad_tier_missing)

    # Out-of-range or bool tier is rejected
    for raw_tier in ("0", "4", "true"):
        bad = tmp_path / f"tier_{raw_tier}.toml"
        bad.write_text(
            f'[sensitive."secret"]\npaths = ["**/.secret"]\ntier = {raw_tier}\nfreeze = false\nsource = "test"\n',
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="tier"):
            load_sensitive_rules(bad)

    # Missing or non-bool freeze is rejected
    for extra in ("", 'freeze = "yes"\n', "freeze = 1\n"):
        bad = tmp_path / f"freeze_{hash(extra)}.toml"
        bad.write_text(
            f'[sensitive."secret"]\npaths = ["**/.secret"]\ntier = 2\n{extra}source = "test"\n',
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="freeze"):
            load_sensitive_rules(bad)


def test_shipped_sensitive_toml_excludes_export_csv():
    """D6 / A6-2: shipped sensitive.toml drops **/*export*.csv while keeping **/customers*.csv."""
    rules = load_sensitive_rules(SENSITIVE_PATH)
    rule = rules.labels["customer export"]
    assert rule.matches("/home/dev/work/customers.csv", "~/work/customers.csv")
    assert rule.matches("/home/dev/work/customers_2026.csv", "~/work/customers_2026.csv")
    assert not rule.matches("/home/dev/work/report_export.csv", "~/work/report_export.csv")
    assert not rule.matches("/home/dev/work/export_metrics.csv", "~/work/export_metrics.csv")
